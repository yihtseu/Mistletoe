#!/usr/bin/env python3
"""Check source mirrors against protocol/lib.rs; fail closed on missing authority.

No consumer is built or rewritten. By design, the narrow source readers reject
unknown syntax instead of treating an unparsed contract as a successful check.
Run --self-test for isolated, in-memory fixtures (no adjacent repos required).
"""

import argparse
import ast
from dataclasses import dataclass
import json
import operator
import os
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch


PROTOCOL_BUILD = "union-core/crates/protocol/build.rs"
PROTOCOL = "union-core/crates/protocol/src/lib.rs"
DISCOVERY = "union-manager/app/src/main/kotlin/com/jlucraft/manager/nativecore/OperationsDiscovery.kt"
OPS = "union-manager/app/src/main/kotlin/com/jlucraft/manager/nativecore/GameOpsProtocol.kt"
SCORING = "paper-scoring-template/src/main/java/com/jlucraft/scoring/UnionScoring.java"
OUTBOX = "paper-scoring-template/src/main/java/com/jlucraft/scoring/ActivityOutbox.java"


class ContractError(ValueError):
    pass


@dataclass
class Source:
    path: str
    text: str

    def __post_init__(self):
        # Preserve strings and newlines so comments cannot satisfy a check and
        # every diagnostic still points into the original source.
        self.code = re.sub(
            r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/',
            lambda m: m[0] if m[0].startswith('"') else re.sub(r"[^\n]", " ", m[0]),
            self.text,
        )

    def location(self, offset=0):
        return f"{self.path}:{self.code.count(chr(10), 0, offset) + 1}"

    def one(self, pattern, expected):
        matches = list(re.finditer(pattern, self.code, re.MULTILINE))
        if len(matches) != 1:
            raise ContractError(
                f"{self.location()}: expected {expected}; found {len(matches)} matching definitions"
            )
        return matches[0]

    def block(self, pattern, expected):
        start = self.one(pattern, expected)
        # Ignore string contents while balancing Rust/Kotlin braces.
        masked = re.sub(r'"(?:\\.|[^"\\])*"', lambda m: " " * len(m[0]), self.code)
        depth = 1
        for end in range(start.end(), len(masked)):
            depth += (masked[end] == "{") - (masked[end] == "}")
            if depth == 0:
                return self.code[start.end():end], start
        raise ContractError(f"{self.location(start.start())}: expected balanced {expected}")


def integer(expression):
    """Evaluate only integer literals and small arithmetic; never eval source."""
    operations = {ast.Mult: operator.mul, ast.Add: operator.add, ast.LShift: operator.lshift}

    def visit(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in operations:
            left, right = visit(node.left), visit(node.right)
            right_limit = 63 if isinstance(node.op, ast.LShift) else 2**63
            if not (0 <= left <= 2**63 and 0 <= right <= right_limit):
                raise ValueError("integer expression out of range")
            return operations[type(node.op)](left, right)
        raise ValueError("unsupported integer expression")

    return visit(ast.parse(expression.strip(), mode="eval").body)


def constant(source, name):
    match = source.one(rf"\bpub const {name}\s*:\s*[^=;]+?=\s*([^;]+);", f"canonical {name}")
    return match[1].strip(), match


def default_organization(sources):
    match = sources[PROTOCOL_BUILD].one(
        r'\bconst DEFAULT_ORGANIZATION\s*:\s*&str\s*=\s*("(?:\\.|[^"\\])*")\s*;',
        "default organization string literal")
    default = json.loads(match[1])
    return os.environ.get("UNION_ORGANIZATION", default)


def rust_string_value(value, sources):
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        pass
    fragment = r'"(?:\\.|[^"\\])*"|organization!\(\)'
    expression = re.fullmatch(
        rf'concat!\(\s*({fragment})(?:\s*,\s*({fragment}))*\s*\)', value)
    if expression is None:
        raise ContractError(f"unsupported Rust string expression: {value}")
    return "".join(
        default_organization(sources) if part == "organization!()" else json.loads(part)
        for part in re.findall(fragment, value[len("concat!("):-1])
    )


def read_only_ops(source):
    enum, enum_match = source.block(r"\bpub enum OpsOp\s*\{", "OpsOp enum")
    prefix = source.code[:enum_match.start()]
    if not re.search(r'#\[serde\([^\n]*rename_all\s*=\s*"snake_case"[^\n]*\)\]\s*$', prefix):
        raise ContractError(f"{source.location(enum_match.start())}: expected OpsOp snake_case serialization")
    # Consume whole variants, including fields. Attributes/renames need an
    # explicit reader update; silently guessing wire names would miss drift.
    variants = re.findall(r"\b([A-Z]\w*)\s*\{[^{}]*\}\s*,?", enum)
    remainder = re.sub(r"\b[A-Z]\w*\s*\{[^{}]*\}\s*,?", "", enum)
    if not variants or remainder.strip():
        raise ContractError(f"{source.location(enum_match.start())}: expected parseable OpsOp variants")
    # The current authority has no classification. Do not infer read-only
    # semantics from English variant names or copy the consumer's allowlist.
    impl, impl_match = source.block(r"\bimpl OpsOp\s*\{", "canonical OpsOp::is_read_only classification")
    method = Source(source.path, impl)
    try:
        body, _ = method.block(r"\b(?:pub\s+)?fn is_read_only\s*\(\s*&self\s*\)\s*->\s*bool\s*\{",
                               "OpsOp::is_read_only(&self) -> bool")
        match = re.fullmatch(r"\s*matches!\s*\(\s*self\s*,([\s\S]*?)\)\s*", body)
        if match is None:
            raise ValueError("expected matches!(self, Self::Variant { .. } | ...)")
        names = []
        for arm in match[1].split("|"):
            variant = re.fullmatch(r"\s*Self::(\w+)\s*\{\s*(?:\.\.)?\s*\}\s*", arm)
            if variant is None or variant[1] not in variants:
                raise ValueError(f"unsupported read-only variant: {arm.strip()}")
            names.append(re.sub(r"(?<!^)(?=[A-Z])", "_", variant[1]).lower())
        return set(names), enum_match
    except (ContractError, ValueError) as error:
        raise ContractError(f"{source.location(impl_match.start())}: expected canonical read-only classification; {error}") from error


def check(sources):
    errors = []

    def compare(path, label, expected_reader, actual_reader):
        location = f"{path}:1"
        observed = ""
        try:
            actual, match = actual_reader(sources[path])
            location = sources[path].location(match.start())
            observed = f"; mirror contains {actual!r}"
            authority = sources[PROTOCOL]
            expected, origin = expected_reader(authority)
            if actual != expected:
                errors.append(
                    f"{sources[path].location(match.start())}: {label}: expected {expected!r} "
                    f"from {authority.location(origin.start())}; found {actual!r}"
                )
        except (ContractError, ValueError, SyntaxError) as error:
            errors.append(f"{location}: {label}: cannot verify; {error}{observed}")
        except KeyError as error:
            errors.append(f"{path}:1: {label}: expected readable source {error.args[0]}")

    def rust_string(name):
        def read(source):
            value, match = constant(source, name)
            return rust_string_value(value, sources), match
        return read

    def rust_integer(name):
        def read(source):
            value, match = constant(source, name)
            return integer(value), match
        return read

    def capture(pattern, expected, decode):
        def read(source):
            match = source.one(pattern, expected)
            return decode(match[1]), match
        return read

    compare(DISCOVERY, "OPERATIONS_PROTOCOL", rust_string("OPS_PROTOCOL"), capture(
        r'\bconst val OPERATIONS_PROTOCOL\s*=\s*("(?:\\.|[^"\\])*")',
        "OPERATIONS_PROTOCOL string literal", json.loads))

    def kotlin_ops(source):
        body, match = source.block(r"\bfun operationsUseRememberedSession\([^{}]*\)\s*:\s*Boolean\s*\{",
                                   "operationsUseRememberedSession")
        inner = Source(source.path, body)
        values = inner.one(r"\breturn operation in setOf\(([^()]*)\)", "literal read-only setOf")[1]
        if not re.fullmatch(r'\s*(?:"[a-z_]+"\s*,\s*)*"[a-z_]+"\s*,?\s*', values):
            raise ContractError(f"{source.location(match.start())}: expected literal read-only OpsOp names")
        return set(re.findall(r'"([a-z_]+)"', values)), match

    compare(OPS, "read-only OpsOp allowlist", read_only_ops, kotlin_ops)
    compare(SCORING, "GAME_SESSION_FILE", rust_string("GAME_SESSION_FILE"), capture(
        r'\bvar assigned\s*=\s*[^;]*\.resolve\(\s*("(?:\\.|[^"\\])*")\s*\)\s*;',
        "assigned game session filename", json.loads))
    compare(SCORING, "protocol_version", rust_integer("GAME_ADAPTER_VERSION"), capture(
        r'session\.get\(\s*"protocol_version"\s*\)\.getAsInt\(\)\s*!=\s*([^;]+?)\)\s*throw\b',
        "protocol_version rejection comparison", integer))
    for name in ("MAX_REPORT_PLAYERS", "MAX_REPORT_BYTES"):
        compare(OUTBOX, name, rust_integer(name), capture(
            rf"\bstatic final int {name}\s*=\s*([^;]+);", name, integer))
    return errors


class SelfTest(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("UNION_ORGANIZATION", None)

    def fixtures(self):
        # Synthetic syntax fixtures, never production contract data.
        return {
            PROTOCOL_BUILD: Source(PROTOCOL_BUILD, 'const DEFAULT_ORGANIZATION: &str = "fixture";'),
            PROTOCOL: Source(PROTOCOL, '''
pub const OPS_PROTOCOL: &str = concat!(organization!(), "/9");
pub const GAME_SESSION_FILE: &str = "fixture.json";
pub const GAME_ADAPTER_VERSION: u32 = 9;
pub const MAX_REPORT_PLAYERS: usize = 7;
pub const MAX_REPORT_BYTES: usize = 3 * 1024;
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OpsOp { ListThings {}, ChangeThings { id: String }, }
impl OpsOp {
    pub fn is_read_only(&self) -> bool { matches!(self, Self::ListThings { .. }) }
}
'''),
            DISCOVERY: Source(DISCOVERY, 'private const val OPERATIONS_PROTOCOL = "fixture/9"'),
            OPS: Source(OPS, '''fun operationsUseRememberedSession(input: JsonObject): Boolean {
return operation in setOf("list_things",)
}'''),
            SCORING: Source(SCORING, '''var assigned = folder.resolve("fixture.json");
if (session.get("protocol_version").getAsInt() != 9) throw new IllegalArgumentException();'''),
            OUTBOX: Source(OUTBOX, '''static final int MAX_REPORT_PLAYERS = 7;
private static final int MAX_REPORT_BYTES = 3072;'''),
        }

    def test_default_organization_drift(self):
        sources = self.fixtures()
        sources[PROTOCOL_BUILD] = Source(
            PROTOCOL_BUILD, 'const DEFAULT_ORGANIZATION: &str = "changed";')
        errors = check(sources)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("expected 'changed/9'", errors[0])

    def test_organization_override_drift(self):
        with patch.dict(os.environ, {"UNION_ORGANIZATION": "acme"}):
            errors = check(self.fixtures())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("expected 'acme/9'", errors[0])

    def test_unsupported_concat_fails_closed(self):
        sources = self.fixtures()
        sources[PROTOCOL] = Source(PROTOCOL, sources[PROTOCOL].text.replace(
            'concat!(organization!(), "/9")', 'concat!(organization!(), unsupported!())'))
        errors = check(sources)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("cannot verify; unsupported Rust string expression", errors[0])

    def test_consistent(self):
        self.assertEqual(check(self.fixtures()), [])

    def test_each_mirror_drift(self):
        for path, old, new in (
            (DISCOVERY, '"fixture/9"', '"drift"'),
            (OPS, '"list_things"', '"change_things"'),
            (SCORING, '"fixture.json"', '"drift.json"'),
            (SCORING, '!= 9', '!= 10'),
            (OUTBOX, '= 7;', '= 8;'),
            (OUTBOX, '= 3072;', '= 3073;'),
        ):
            with self.subTest(path=path, old=old):
                sources = self.fixtures()
                sources[path] = Source(path, sources[path].text.replace(old, new))
                errors = check(sources)
                self.assertEqual(len(errors), 1, errors)
                self.assertRegex(errors[0], re.escape(path) + r":\d+:.*expected.*found")

    def test_authority_changes_drive_expectations(self):
        sources = self.fixtures()
        sources[PROTOCOL] = Source(PROTOCOL, sources[PROTOCOL].text.replace(
            "Self::ListThings { .. }", "Self::ChangeThings { .. }"))
        self.assertIn("expected {'change_things'}", check(sources)[0])

    def test_missing_authority_fails_closed(self):
        sources = self.fixtures()
        sources[PROTOCOL] = Source(PROTOCOL, sources[PROTOCOL].text.split("impl OpsOp")[0].replace(
            "pub const MAX_REPORT_PLAYERS: usize = 7;", ""))
        errors = check(sources)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(all("cannot verify" in error for error in errors))

    def test_comments_and_missing_consumers(self):
        sources = self.fixtures()
        sources[DISCOVERY] = Source(DISCOVERY, '// const val OPERATIONS_PROTOCOL = "decoy"\n'
                                    + sources[DISCOVERY].text)
        self.assertEqual(check(sources), [])
        del sources[OUTBOX]
        self.assertEqual(len(check(sources)), 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run isolated source-reader tests")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest))
        return 0 if result.wasSuccessful() else 1
    workspace = Path(__file__).resolve().parents[2]
    sources, errors = {}, []
    for path in (PROTOCOL, PROTOCOL_BUILD, DISCOVERY, OPS, SCORING, OUTBOX):
        try:
            sources[path] = Source(path, (workspace / path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError) as error:
            errors.append(f"{path}:1: expected readable UTF-8 source; {error}")
    errors.extend(check(sources))
    if errors:
        print("Contract checks failed:", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1
    print("All six contract mirrors match crates/protocol/src/lib.rs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
