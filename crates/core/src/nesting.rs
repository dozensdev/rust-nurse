/// Maximum bracket nesting depth accepted before parsing a Rust file.
/// Deeper nesting is machine-generated/pathological and would overflow the
/// stack inside syn's recursive parser (killing the whole scan); such files
/// are reported and skipped instead.
pub const MAX_PARSE_NESTING_DEPTH: usize = 500;

/// Rough maximum bracket nesting depth of raw source, skipping line/block
/// comments and string/char literals. Deliberately conservative: when unsure
/// whether a quote starts a literal or a lifetime, it is treated as a literal
/// opener only in unambiguous cases.
pub fn raw_bracket_depth(content: &str) -> usize {
    #[derive(Clone, Copy, PartialEq)]
    enum St {
        Code,
        LineComment,
        BlockComment,
        Str,
        Char,
    }

    let mut st = St::Code;
    let mut depth = 0usize;
    let mut max = 0usize;
    let mut block_comment_depth = 0usize;
    let mut escape = false;
    let chars: Vec<char> = content.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match st {
            St::Code => match c {
                '/' if chars.get(i + 1) == Some(&'/') => {
                    st = St::LineComment;
                    i += 1;
                }
                '/' if chars.get(i + 1) == Some(&'*') => {
                    st = St::BlockComment;
                    block_comment_depth = 1;
                    i += 1;
                }
                '"' => st = St::Str,
                '\'' => {
                    // Distinguish char literals ('x', '\n') from lifetimes ('a, 'static).
                    let next = chars.get(i + 1).copied();
                    let is_char = match next {
                        Some('\\') => true,
                        Some(n) if n.is_alphanumeric() || n == '_' => {
                            matches!(chars.get(i + 2), Some('\''))
                        }
                        _ => true,
                    };
                    if is_char {
                        st = St::Char;
                    }
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    if depth > max {
                        max = depth;
                    }
                }
                ')' | ']' | '}' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            },
            St::LineComment => {
                if c == '\n' {
                    st = St::Code;
                }
            }
            St::BlockComment => {
                if c == '*' && chars.get(i + 1) == Some(&'/') {
                    block_comment_depth -= 1;
                    if block_comment_depth == 0 {
                        st = St::Code;
                    }
                    i += 1;
                } else if c == '/' && chars.get(i + 1) == Some(&'*') {
                    block_comment_depth += 1;
                    i += 1;
                }
            }
            St::Str | St::Char => {
                if escape {
                    escape = false;
                } else if c == '\\' {
                    escape = true;
                } else if (st == St::Str && c == '"') || (st == St::Char && c == '\'') {
                    st = St::Code;
                }
            }
        }
        i += 1;
    }
    max
}

/// True when the file's bracket nesting is too deep to parse safely.
pub fn exceeds_parse_nesting_depth(content: &str) -> bool {
    raw_bracket_depth(content) > MAX_PARSE_NESTING_DEPTH
}
