//! Comment- and string-aware token scanning of Lean sources.
//!
//! Lean comments nest (`/-` opens, `-/` closes, block comments nest), line
//! comments run to end of line (`--`), and string literals follow C-style
//! escaping. Tokens inside any of those regions never count as code, so
//! `sorry` inside a comment or string literal is not a stub.

/// Tokens that mark unproven stubs in Lean code.
pub const STUB_TOKENS: &[&str] = &["sorry", "admit", "stop", "sorryAx"];
/// Keyword introducing an axiom declaration.
pub const AXIOM_TOKEN: &str = "axiom";

/// A token occurrence in source code, with the 1-based line it starts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanHit {
    pub line: usize,
    pub token: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Region {
    Code,
    LineComment,
    BlockComment,
    String,
}

/// Scan source for whole-word occurrences of any token, skipping comments
/// (including nested block comments) and string literals.
pub fn scan(source: &str, tokens: &[&str]) -> Vec<ScanHit> {
    let mut hits = Vec::new();
    let mut region = Region::Code;
    let mut block_depth = 0usize;
    let mut line = 1usize;
    let mut chars = source.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        if c == '\n' {
            line += 1;
        }
        match region {
            Region::Code => match (c, chars.peek().map(|&(_, next)| next)) {
                ('-', Some('-')) => {
                    chars.next();
                    region = Region::LineComment;
                    continue;
                }
                ('/', Some('-')) => {
                    chars.next();
                    block_depth = 1;
                    region = Region::BlockComment;
                    continue;
                }
                ('"', _) => {
                    region = Region::String;
                    continue;
                }
                _ => {}
            },
            Region::LineComment => {
                if c == '\n' {
                    region = Region::Code;
                }
                continue;
            }
            Region::BlockComment => match (c, chars.peek().map(|&(_, next)| next)) {
                ('/', Some('-')) => {
                    chars.next();
                    block_depth += 1;
                    continue;
                }
                ('-', Some('/')) => {
                    chars.next();
                    block_depth -= 1;
                    if block_depth == 0 {
                        region = Region::Code;
                    }
                    continue;
                }
                _ => continue,
            },
            Region::String => {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    region = Region::Code;
                }
                continue;
            }
        }
        // Code region: check token matches anchored at `index`.
        for token in tokens {
            if !source[index..].starts_with(token) {
                continue;
            }
            let before_ok = source[..index]
                .chars()
                .next_back()
                .is_none_or(|prev| !is_identifier_char(prev));
            let after = source[index + token.len()..].chars().next();
            let after_ok = after.is_none_or(|next| !is_identifier_char(next));
            if before_ok && after_ok {
                hits.push(ScanHit {
                    line,
                    token: (*token).to_string(),
                });
            }
        }
    }
    hits
}

fn is_identifier_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '\''
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit_lines(source: &str, tokens: &[&str]) -> Vec<usize> {
        scan(source, tokens)
            .into_iter()
            .map(|hit| hit.line)
            .collect()
    }

    #[test]
    fn finds_whole_word_tokens_with_line_numbers() {
        let source = "theorem a : True := sorry\ntheorem b := by admit\n";
        assert_eq!(hit_lines(source, STUB_TOKENS), vec![1, 2]);
    }

    #[test]
    fn skips_line_and_nested_block_comments() {
        let source = concat!(
            "-- sorry in a line comment\n",
            "/- sorry in a block comment -/\n",
            "/- outer /- nested sorry -/ still comment -/\n",
            "theorem a : True := trivial\n",
        );
        assert!(scan(source, STUB_TOKENS).is_empty());
        assert_eq!(hit_lines("sorry\n/- x -/ sorry", STUB_TOKENS), vec![1, 2]);
    }

    #[test]
    fn skips_string_literals() {
        let source = "def msg : String := \"a sorry string\"\ntheorem a : True := trivial\n";
        assert!(scan(source, STUB_TOKENS).is_empty());
        let escaped = "def msg : String := \"quote \\\" sorry\"\nsorry\n";
        assert_eq!(hit_lines(escaped, STUB_TOKENS), vec![2]);
    }

    #[test]
    fn matches_only_whole_words() {
        assert!(scan("def sorries : Nat := 1\ndef x := sorryAxFree", STUB_TOKENS).is_empty());
        assert_eq!(hit_lines("axiom bad : False", &[AXIOM_TOKEN]), vec![1]);
        assert_eq!(
            hit_lines("-- axiom hidden\ntheorem t := 1", &[AXIOM_TOKEN]),
            Vec::<usize>::new()
        );
    }
}
