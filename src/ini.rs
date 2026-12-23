//! Reads INI text the way PHP does, for php.ini, the scan folder's files, `.user.ini` files and
//! PHP-FPM's configuration, which uses the same reader.
//!
//! This follows PHP's own scanner and grammar (Zend/zend_ini_scanner.l and zend_ini_parser.y,
//! INI_SCANNER_NORMAL, branch PHP-8.4) state by state, because the odd cases matter: PHP stops
//! reading a file at its first syntax error, and an unquoted `=`, `(` or `"` in a password is
//! enough for one. Everything after it is not used, so it must not be judged as if it were.
//! `tests/data/ini-cases.jsonl` holds what a real PHP answered for thousands of odd files.
//!
//! `${NAME}` takes a setting read earlier, then an environment variable, then the fallback in
//! `${NAME:-fallback}`. The environment depends on how PHP is started, so such a value is kept
//! as unresolved instead of being guessed.

use std::collections::BTreeMap;

/// Where a group of settings applies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Section {
    /// Before any section.
    #[default]
    Global,
    /// A plain named section: a pool in PHP-FPM's files; nothing special in php.ini.
    Named(String),
    /// `[PATH=/var/www/site]`: only for requests to scripts under that path (CGI and FPM).
    Path(String),
    /// `[HOST=example.com]`: only for requests to that host name (CGI and FPM).
    Host(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub section: Section,
    /// As written, including any `[offset]`, such as `php_admin_value[display_errors]`.
    pub key: String,
    /// The value PHP gets, with booleans turned into "1" and "".
    pub value: String,
    /// The value as written, without the comment.
    pub raw: String,
    /// Environment variables used through `${VAR}`; when not empty the value is not known.
    pub unresolved: Vec<String>,
    /// 1-based line where the setting starts.
    pub line: usize,
}

#[derive(Debug, Default, Clone)]
pub struct Parsed {
    pub entries: Vec<Entry>,
    /// The section in effect at the end.
    pub section: Section,
    /// The line where PHP stops reading, with the reason. Later settings are not in `entries`.
    pub problem: Option<(usize, String)>,
}

/// Whose rules apply on top of the shared syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// php.ini and the scan folder (main/php_ini.c). `[PATH=]` and `[HOST=]` sections are
    /// special and last to the end of the file: a plain section does not end them.
    PhpIni,
    /// `.user.ini`: the same rules, but `${NAME}` sees php.ini's settings, not the file's own.
    UserIni,
    /// PHP-FPM's files, where every section is a pool or `[global]`.
    Fpm,
}

/// Settings read before this text, by name: (value, unresolved variables).
pub type Known = BTreeMap<String, (String, Vec<String>)>;

pub fn parse(text: &str, reader: Reader, known: &Known) -> Parsed {
    if reader != Reader::Fpm {
        return read(text, reader, known, Section::Global);
    }
    // PHP-FPM gives each line to the reader on its own (fpm_conf.c, fpm_conf_load_ini_file).
    let mut out = Parsed::default();
    let mut section = Section::Global;
    for (i, line) in text.split('\n').enumerate() {
        let one = read(&format!("{line}\n"), reader, known, section);
        section = one.section;
        out.entries
            .extend(one.entries.into_iter().map(|e| Entry { line: i + 1, ..e }));
        if let Some((_, why)) = one.problem {
            out.problem = Some((i + 1, why));
            break;
        }
    }
    out.section = section;
    out
}

fn read(text: &str, reader: Reader, known: &Known, section: Section) -> Parsed {
    let mut p = Parser {
        scan: Scanner::new(text.as_bytes()),
        ahead: None,
        reader,
        known,
        own: BTreeMap::new(),
        section,
        depth: 0,
        out: Parsed::default(),
    };
    match p.statements() {
        Err((at, why)) => p.out.problem = Some((p.scan.line_of(at), why)),
        // PHP gives no error for this. PHP-FPM loses only the rest of the line.
        Ok(()) if reader != Reader::Fpm => {
            p.out.problem = p.scan.stopped.map(|(at, why)| {
                (
                    p.scan.line_of(at),
                    format!("{why}, which PHP does not even warn about"),
                )
            });
        }
        Ok(()) => {}
    }
    p.out.section = p.section;
    p.out
}

// ---------------------------------------------------------------------------------- scanner

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Initial,
    Offset,
    SectionValue,
    Value,
    DoubleQuotes,
    VarName,
    VarFallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    End,
    EndOfLine,
    Section,
    /// `]`, `=`, `"`, `}`, an operator, or a character that is not allowed where it stands.
    Char(u8),
    True,
    False,
    Null,
    Label(Vec<u8>),
    /// The name before `[`.
    OffsetName(Vec<u8>),
    Constant(Vec<u8>),
    /// Any other piece of a value.
    Text(Vec<u8>),
    DollarCurly,
    VarName(Vec<u8>),
    Fallback,
}

#[derive(Debug, Clone)]
struct Lexed {
    token: Token,
    start: usize,
    end: usize,
}

struct Scanner<'a> {
    b: &'a [u8],
    at: usize,
    state: State,
    stack: Vec<State>,
    /// Where and why PHP takes the text as ended before its end.
    stopped: Option<(usize, &'static str)>,
    /// The last place `line_of` was asked for and its line, so that a file is counted once.
    counted: (usize, usize),
}

fn blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn label_char(c: u8) -> bool {
    !b"=\n\r\t;&|^$~(){}!\"[]\0".contains(&c)
}

/// Up to three places a pattern's next piece can end at.
type Ends = [Option<usize>; 3];

impl<'a> Scanner<'a> {
    fn new(b: &'a [u8]) -> Self {
        Scanner {
            b,
            at: if b.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 },
            state: State::Initial,
            stack: Vec::new(),
            stopped: None,
            counted: (0, 1),
        }
    }

    fn get(&self, i: usize) -> Option<u8> {
        self.b.get(i).copied()
    }

    fn line_of(&mut self, at: usize) -> usize {
        let at = at.min(self.b.len());
        let (mut i, mut line) = self.counted;
        if i > at {
            (i, line) = (0, 1);
        }
        while i < at {
            // "\r\n" is one line end, counted at its "\n".
            let end = self.b[i] == b'\n' || (self.b[i] == b'\r' && self.get(i + 1) != Some(b'\n'));
            line += usize::from(end);
            i += 1;
        }
        self.counted = (at, line);
        line
    }

    fn while_(&self, mut i: usize, f: impl Fn(u8) -> bool) -> usize {
        while self.get(i).is_some_and(&f) {
            i += 1;
        }
        i
    }

    /// The end of a newline at `i`.
    fn newline(&self, i: usize) -> Option<usize> {
        match (self.get(i)?, self.get(i + 1)) {
            (b'\r', Some(b'\n')) => Some(i + 2),
            (b'\r' | b'\n', _) => Some(i + 1),
            _ => None,
        }
    }

    /// Blanks, `;`, and the rest of the line with its newline.
    fn comment(&self, i: usize) -> Option<usize> {
        let i = self.while_(i, blank);
        (self.get(i) == Some(b';')).then(|| {
            let end = self.while_(i, |c| c != b'\r' && c != b'\n');
            self.newline(end).unwrap_or(end)
        })
    }

    /// `$` and the character after it (not `{`), or `$\` and the character after that.
    fn literal_dollar(&self, i: usize) -> [Option<usize>; 2] {
        if self.get(i) != Some(b'$') {
            return [None, None];
        }
        match self.get(i + 1) {
            None | Some(b'{' | 0) => [None, None],
            Some(b'\\') => [Some(i + 2), self.any(i + 2)],
            Some(_) => [Some(i + 2), None],
        }
    }

    fn any(&self, i: usize) -> Option<usize> {
        (i < self.b.len()).then_some(i + 1)
    }

    /// The longest run of pieces, as re2c matches: every way to read it is followed.
    fn longest(&self, start: usize, piece: impl Fn(&Self, usize) -> Ends) -> usize {
        // Places reached but not yet followed; pieces are at most three characters long.
        let mut open = [false; 4];
        open[0] = true;
        let (mut i, mut last) = (start, start);
        while open.iter().any(|o| *o) {
            if open[0] {
                last = i;
                for end in piece(self, i).into_iter().flatten() {
                    open[end - i] = true;
                }
            }
            open = [open[1], open[2], open[3], false];
            i += 1;
        }
        last
    }

    fn value_piece(&self, i: usize) -> Ends {
        let [a, b] = self.literal_dollar(i);
        let one = self
            .get(i)
            .filter(|c| !b"$= \t\n\r;&|^~()!\"'\0".contains(c))
            .map(|_| i + 1);
        [one, a, b]
    }

    /// Section names, offsets and fallbacks: one character, or any after a backslash.
    fn loose_piece(&self, i: usize, close: u8) -> Ends {
        let [a, b] = self.literal_dollar(i);
        match self.get(i) {
            Some(b'\\') => [self.any(i + 1), None, None],
            Some(c) if c != close && !b"$\n\r;\"'".contains(&c) => [Some(i + 1), None, None],
            _ => [None, a, b],
        }
    }

    fn constant(&self, i: usize) -> usize {
        match self.get(i) {
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
                self.while_(i, |c| c.is_ascii_alphanumeric() || c == b'_')
            }
            _ => i,
        }
    }

    /// true/on/yes, false/off/no/none, null, in any case, with the blanks after them.
    fn word(&self, i: usize) -> Option<(Token, usize)> {
        let end = self.while_(i, |c| c.is_ascii_alphabetic());
        // The longest word that starts the text, as in "nonesuch"; a longer match decides later.
        [
            ("false", Token::False),
            ("true", Token::True),
            ("none", Token::False),
            ("null", Token::Null),
            ("yes", Token::True),
            ("off", Token::False),
            ("on", Token::True),
            ("no", Token::False),
        ]
        .into_iter()
        .find(|(w, _)| {
            end - i >= w.len() && self.b[i..i + w.len()].eq_ignore_ascii_case(w.as_bytes())
        })
        .map(|(w, t)| (t, self.while_(i + w.len(), blank)))
    }

    fn trimmed(&self, start: usize, end: usize) -> Vec<u8> {
        let mut s = &self.b[start..end];
        while let [first, rest @ ..] = s
            && blank(*first)
        {
            s = rest;
        }
        while let [rest @ .., last] = s
            && matches!(last, b' ' | b'\t' | b'\r' | b'\n')
        {
            s = rest;
        }
        s.to_vec()
    }

    fn push(&mut self, s: State) {
        self.stack.push(self.state);
        self.state = s;
    }

    fn pop(&mut self) {
        self.state = self.stack.pop().unwrap_or(State::Initial);
    }

    fn next(&mut self) -> Lexed {
        let (token, start) = loop {
            let start = self.at;
            if start >= self.b.len() {
                if self.state == State::Value {
                    self.state = State::Initial;
                    break (Token::EndOfLine, start);
                }
                break (Token::End, start);
            }
            let found = match self.state {
                State::Initial => self.initial(),
                State::Value => Some(self.value()),
                State::Offset | State::SectionValue => Some(self.name()),
                State::VarName => Some(self.var_name()),
                State::VarFallback => Some(self.fallback()),
                State::DoubleQuotes => Some(self.quoted()),
            };
            if let Some(t) = found {
                break (t, start);
            }
        };
        Lexed {
            token,
            start,
            end: self.at,
        }
    }

    fn stop(&mut self, why: &'static str) -> Token {
        self.stopped = Some((self.at, why));
        self.at = self.b.len();
        self.state = State::Initial;
        Token::End
    }

    /// Takes the longest of the matches given; the first of equals, as re2c does.
    fn pick(&mut self, options: Vec<(Option<usize>, Token)>) -> Option<Token> {
        let i = self.at;
        let mut best: Option<(usize, Token)> = None;
        for (end, t) in options {
            if let Some(e) = end.filter(|e| *e > i)
                && best.as_ref().is_none_or(|b| e > b.0)
            {
                best = Some((e, t));
            }
        }
        let (end, t) = best?;
        self.at = end;
        Some(t)
    }

    fn initial(&mut self) -> Option<Token> {
        let i = self.at;
        let label = self.while_(i, label_char);
        let blanks = self.while_(i, blank);
        let offset =
            (label > i && self.get(label) == Some(b'[')).then(|| self.while_(label + 1, blank));
        let equals = (self.get(blanks) == Some(b'=')).then(|| self.while_(blanks + 1, blank));
        let (word, word_end) = self
            .word(i)
            .map_or((Token::Null, None), |(t, e)| (t, Some(e)));
        let single = self
            .get(i)
            .filter(|c| b":,.[]\"'()&|^+-/*=%$!~<>?@{}".contains(c));
        let t = self.pick(vec![
            ((self.b[i] == b'[').then_some(i + 1), Token::Section),
            (offset, Token::OffsetName(Vec::new())),
            (word_end, word),
            (Some(label), Token::Label(Vec::new())),
            (equals, Token::Char(b'=')),
            (single.map(|_| i + 1), Token::Char(self.b[i])),
            (Some(blanks), Token::Text(Vec::new())),
            (self.newline(blanks), Token::EndOfLine),
            (self.comment(i), Token::EndOfLine),
        ]);
        Some(match t {
            None => self.stop("a zero byte"),
            Some(Token::Text(_)) => return None, // blanks only
            Some(Token::Section) => {
                self.state = State::SectionValue;
                Token::Section
            }
            Some(Token::OffsetName(_)) => {
                self.state = State::Offset;
                Token::OffsetName(self.trimmed(i, label))
            }
            Some(Token::Label(_)) => Token::Label(self.trimmed(i, label)),
            Some(Token::Char(b'=')) => {
                self.state = State::Value;
                Token::Char(b'=')
            }
            Some(t) => t,
        })
    }

    /// `'...'` with something in it, taken as it is.
    fn single_quoted(&self, i: usize) -> Option<usize> {
        if self.get(i) != Some(b'\'') {
            return None;
        }
        let end = self.while_(i + 1, |c| c != b'\'');
        (end > i + 1 && end < self.b.len()).then_some(end + 1)
    }

    fn dollar_curly(&self, i: usize) -> Option<usize> {
        self.b[i..].starts_with(b"${").then_some(i + 2)
    }

    fn opening_quote(&self, i: usize) -> Option<usize> {
        let i = self.while_(i, blank);
        (self.get(i) == Some(b'"')).then_some(i + 1)
    }

    /// Fills in the text of a piece and moves to the state its token leads to.
    fn finish(&mut self, t: Token, start: usize) -> Token {
        match t {
            Token::DollarCurly => self.push(State::VarName),
            Token::Char(b'"') => self.push(State::DoubleQuotes),
            Token::Constant(_) => return Token::Constant(self.b[start..self.at].to_vec()),
            Token::Text(_) if self.b[start] == b'\'' => {
                return Token::Text(self.b[start + 1..self.at - 1].to_vec());
            }
            Token::Text(_) => return Token::Text(self.b[start..self.at].to_vec()),
            _ => {}
        }
        t
    }

    fn value(&mut self) -> Token {
        let i = self.at;
        let blanks = self.while_(i, blank);
        let (word, word_end) = self
            .word(i)
            .map_or((Token::Null, None), |(t, e)| (t, Some(e)));
        let operator = b"&|^~()!"
            .contains(&self.b[i])
            .then(|| self.while_(i + 1, blank));
        let text = || Token::Text(Vec::new());
        let t = self.pick(vec![
            (self.single_quoted(i), text()),
            (self.dollar_curly(i), Token::DollarCurly),
            (word_end, word),
            (self.newline(blanks), Token::EndOfLine),
            (Some(self.constant(i)), Token::Constant(Vec::new())),
            (operator, Token::Char(self.b[i])),
            (Some(self.longest(i, Self::value_piece)), text()),
            (self.opening_quote(i), Token::Char(b'"')),
            (Some(blanks), text()),
            (self.comment(i), Token::EndOfLine),
        ]);
        match t {
            Some(Token::EndOfLine) => {
                self.state = State::Initial;
                Token::EndOfLine
            }
            Some(t) => self.finish(t, i),
            // Looking for the closing quote, the scanner runs into the end of the file and PHP
            // takes this for the end. An empty '' is skipped like any other sign.
            None if self.b[i] == b'\'' && self.get(i + 1) != Some(b'\'') => {
                self.stop("a single quote that is never closed")
            }
            // `=` ends the value and is then an error; anything else is skipped.
            None => {
                if self.b[i] != b'=' {
                    self.at = i + 1;
                }
                self.state = State::Initial;
                Token::EndOfLine
            }
        }
    }

    /// Inside `[...]`: a section's name, or the offset of a setting.
    fn name(&mut self) -> Token {
        let i = self.at;
        let section = self.state == State::SectionValue;
        let blanks = self.while_(i, blank);
        let close = if section {
            (self.b[i] == b']').then(|| {
                let end = self.while_(i + 1, blank);
                self.newline(end).unwrap_or(end)
            })
        } else {
            (self.get(blanks) == Some(b']')).then_some(blanks + 1)
        };
        let t = self.pick(vec![
            (self.single_quoted(i), Token::Text(Vec::new())),
            (close, Token::Char(b']')),
            (self.dollar_curly(i), Token::DollarCurly),
            (Some(self.constant(i)), Token::Constant(Vec::new())),
            (
                Some(self.longest(i, |s, i| s.loose_piece(i, b']'))),
                Token::Text(Vec::new()),
            ),
            (self.opening_quote(i), Token::Char(b'"')),
        ]);
        match t {
            Some(Token::Char(b']')) => {
                self.state = State::Initial;
                Token::Char(b']')
            }
            Some(t) => self.finish(t, i),
            None => Token::End,
        }
    }

    fn var_name(&mut self) -> Token {
        let i = self.at;
        if self.b[i..].starts_with(b":-") {
            self.at = i + 2;
            self.pop();
            self.push(State::VarFallback);
            return Token::Fallback;
        }
        if self.b[i] == b'}' {
            self.at = i + 1;
            self.pop();
            return Token::Char(b'}');
        }
        if !label_char(self.b[i]) {
            return Token::End;
        }
        let mut end = i + 1;
        while end < self.b.len() && label_char(self.b[end]) && !self.b[end..].starts_with(b":-") {
            end += 1;
        }
        self.at = end;
        Token::VarName(self.trimmed(i, end))
    }

    fn fallback(&mut self) -> Token {
        let i = self.at;
        let t = self.pick(vec![
            (self.dollar_curly(i), Token::DollarCurly),
            ((self.b[i] == b'}').then_some(i + 1), Token::Char(b'}')),
            (Some(self.constant(i)), Token::Constant(Vec::new())),
            (
                Some(self.longest(i, |s, i| s.loose_piece(i, b'}'))),
                Token::Text(Vec::new()),
            ),
            (self.opening_quote(i), Token::Char(b'"')),
        ]);
        match t {
            Some(Token::Char(b'}')) => {
                self.pop();
                Token::Char(b'}')
            }
            Some(t) => self.finish(t, i),
            None => Token::End,
        }
    }

    fn quoted(&mut self) -> Token {
        let i = self.at;
        if let Some(end) = self.dollar_curly(i) {
            self.at = end;
            self.push(State::VarName);
            return Token::DollarCurly;
        }
        if self.b[i] == b'"' {
            self.at = self.while_(i + 1, blank);
            self.pop();
            return Token::Char(b'"');
        }
        let mut out = Vec::new();
        let mut s = i;
        while let Some(c) = self.get(s) {
            match (c, self.get(s + 1)) {
                (b'"', _) | (b'$', Some(b'{')) => break,
                // A Windows path may end in a backslash: "C:\php\" and the line's end.
                (b'\\', Some(b'"')) if matches!(self.get(s + 2), None | Some(b'\n' | b'\r')) => {
                    out.push(b'\\');
                    s += 1;
                    break;
                }
                (b'\\', Some(e @ (b'"' | b'\\' | b'$'))) => {
                    out.push(e);
                    s += 2;
                }
                (b'\\', Some(e)) => {
                    out.extend([b'\\', e]);
                    s += 2;
                }
                _ => {
                    out.push(c);
                    s += 1;
                }
            }
        }
        self.at = s;
        Token::Text(out)
    }
}

// ----------------------------------------------------------------------------------- grammar

/// A value being put together.
#[derive(Debug, Default, Clone)]
struct Piece {
    text: Vec<u8>,
    unresolved: Vec<String>,
}

impl Piece {
    fn add(&mut self, other: Piece) {
        self.text.extend(other.text);
        self.unresolved.extend(other.unresolved);
    }

    fn string(&self) -> String {
        String::from_utf8_lossy(&self.text).into_owned()
    }

    fn number(&self) -> i32 {
        leading_number(&String::from_utf8_lossy(&self.text)) as i32
    }
}

type Failure = (usize, String);

const NEEDS: &str = "a value with signs such as = ( ) & \" needs double quotes around it";

struct Parser<'a> {
    scan: Scanner<'a>,
    ahead: Option<Lexed>,
    reader: Reader,
    known: &'a Known,
    /// Settings of this text so far, which `${NAME}` in php.ini sees.
    own: Known,
    section: Section,
    /// Brackets and variables inside each other: limited, so that no file can exhaust the stack.
    depth: usize,
    out: Parsed,
}

const MAX_NESTING: usize = 100;

impl Parser<'_> {
    fn peek(&mut self) -> &Lexed {
        if self.ahead.is_none() {
            self.ahead = Some(self.scan.next());
        }
        self.ahead.as_ref().unwrap()
    }

    fn take(&mut self) -> Lexed {
        self.peek();
        self.ahead.take().unwrap()
    }

    fn unexpected(&mut self, context: &str) -> Failure {
        let l = self.peek().clone();
        let what = match &l.token {
            Token::End | Token::EndOfLine => "the line ends too early".to_string(),
            _ => {
                let text = String::from_utf8_lossy(&self.scan.b[l.start..l.end]).into_owned();
                // A name can be long, and a value may be a password: only its first sign.
                let shown = match text.trim_start().chars().next() {
                    Some(c) if !c.is_alphanumeric() => format!("`{c}`"),
                    _ => "a word".into(),
                };
                format!("{shown} is not allowed here")
            }
        };
        (l.start, format!("{what} ({context})"))
    }

    fn expect(&mut self, c: u8, context: &str) -> Result<(), Failure> {
        if self.peek().token == Token::Char(c) {
            self.take();
            return Ok(());
        }
        Err(self.unexpected(context))
    }

    fn statements(&mut self) -> Result<(), Failure> {
        loop {
            let l = self.take();
            match l.token {
                Token::End => return Ok(()),
                Token::EndOfLine => {}
                Token::Section => {
                    let name = self.pieces(false)?;
                    self.expect(b']', "a section name without its closing ]")?;
                    self.enter(&name.string());
                }
                Token::Label(key) => {
                    if self.peek().token != Token::Char(b'=') {
                        // A name alone: php.ini ignores it (main/php_ini.c, "nothing to do").
                        if self.reader == Reader::Fpm {
                            return Err((l.start, "a setting without = and a value".into()));
                        }
                        continue;
                    }
                    self.take();
                    self.entry(l.start, key)?;
                }
                Token::OffsetName(mut key) => {
                    let offset = self.pieces(true)?;
                    self.expect(b']', "a setting's [ without its closing ]")?;
                    self.expect(b'=', "a setting without = and a value")?;
                    key.push(b'[');
                    key.extend(offset.text);
                    key.push(b']');
                    self.entry(l.start, key)?;
                }
                _ => {
                    self.ahead = Some(l);
                    return Err(self.unexpected(NEEDS));
                }
            }
        }
    }

    /// main/php_ini.c, php_ini_parser_cb, ZEND_INI_PARSER_SECTION.
    fn enter(&mut self, name: &str) {
        let special = |word: &str| {
            let rest = name
                .get(4..)
                .filter(|_| self.reader != Reader::Fpm && name[..4].eq_ignore_ascii_case(word))?;
            let rest = rest.trim_end_matches(['/', '\\']);
            Some(rest.trim_start_matches(['=', ' ', '\t']).to_string())
        };
        self.section = if let Some(p) = special("PATH") {
            Section::Path(p)
        } else if let Some(h) = special("HOST") {
            Section::Host(h.to_ascii_lowercase())
        } else if self.reader != Reader::Fpm
            && matches!(self.section, Section::Path(_) | Section::Host(_))
        {
            return;
        } else {
            Section::Named(name.trim().to_string())
        };
    }

    fn entry(&mut self, start: usize, key: Vec<u8>) -> Result<(), Failure> {
        let from = self.peek().start;
        let mut to = from;
        let value = match self.peek().token {
            Token::True => {
                to = self.take().end;
                Piece {
                    text: b"1".to_vec(),
                    ..Piece::default()
                }
            }
            Token::False | Token::Null => {
                to = self.take().end;
                Piece::default()
            }
            Token::EndOfLine => {
                self.take();
                Piece::default()
            }
            _ => {
                let v = self.expression(&mut to)?;
                // The next piece is read already: the value ends before it.
                to = to.min(self.peek().start);
                v
            }
        };
        let key = String::from_utf8_lossy(&key).into_owned();
        let raw = String::from_utf8_lossy(&self.scan.b[from..to.max(from)])
            .trim()
            .to_string();
        let mut unresolved = value.unresolved.clone();
        unresolved.dedup();
        if self.reader == Reader::PhpIni
            && matches!(self.section, Section::Global | Section::Named(_))
        {
            self.own
                .insert(key.clone(), (value.string(), unresolved.clone()));
        }
        self.out.entries.push(Entry {
            section: self.section.clone(),
            key,
            value: value.string(),
            raw,
            unresolved,
            line: self.scan.line_of(start),
        });
        Ok(())
    }

    /// `|`, `&` and `^` bind equally and from the left; `~` and `!` bind to what follows.
    fn expression(&mut self, to: &mut usize) -> Result<Piece, Failure> {
        let mut left = self.operand(to)?;
        while let Token::Char(op @ (b'|' | b'&' | b'^')) = self.peek().token {
            self.take();
            let right = self.operand(to)?;
            let (a, b) = (left.number(), right.number());
            left.text = match op {
                b'|' => a | b,
                b'&' => a & b,
                _ => a ^ b,
            }
            .to_string()
            .into_bytes();
            left.unresolved.extend(right.unresolved);
        }
        Ok(left)
    }

    fn operand(&mut self, to: &mut usize) -> Result<Piece, Failure> {
        match self.peek().token {
            Token::Char(op @ (b'~' | b'!')) => {
                // Many in a row are read in a loop, so that no file can exhaust the stack.
                let mut ops = vec![op];
                self.take();
                while let Token::Char(op @ (b'~' | b'!')) = self.peek().token {
                    ops.push(op);
                    self.take();
                }
                let mut v = self.operand(to)?;
                for op in ops.into_iter().rev() {
                    let n = v.number();
                    v.text = if op == b'~' { !n } else { i32::from(n == 0) }
                        .to_string()
                        .into_bytes();
                }
                Ok(v)
            }
            Token::Char(b'(') => {
                let at = self.take().start;
                self.depth += 1;
                if self.depth > MAX_NESTING {
                    return Err((at, "too many brackets inside each other".into()));
                }
                let v = self.expression(to)?;
                self.depth -= 1;
                if self.peek().token != Token::Char(b')') {
                    return Err(self.unexpected(NEEDS));
                }
                *to = self.take().end;
                Ok(v)
            }
            Token::Constant(_) | Token::Text(_) | Token::DollarCurly | Token::Char(b'"') => {
                let v = self.pieces(true)?;
                *to = self.peek().start;
                Ok(v)
            }
            _ => Err(self.unexpected(NEEDS)),
        }
    }

    /// Words, quoted text and variables next to each other, joined. May be empty.
    fn pieces(&mut self, constants: bool) -> Result<Piece, Failure> {
        let mut out = Piece::default();
        loop {
            match &self.peek().token {
                Token::Constant(name) => {
                    let text = match std::str::from_utf8(name).ok().and_then(error_level) {
                        Some(n) if constants => n.to_string().into_bytes(),
                        _ => name.clone(),
                    };
                    out.text.extend(text);
                    self.take();
                }
                Token::Text(t) => {
                    out.text.extend(t);
                    self.ahead = None;
                }
                Token::DollarCurly => {
                    let v = self.variable()?;
                    out.add(v);
                }
                Token::Char(b'"') => {
                    let opened = self.take().start;
                    loop {
                        match &self.peek().token {
                            Token::Text(t) => {
                                out.text.extend(t);
                                self.ahead = None;
                            }
                            Token::DollarCurly => {
                                let v = self.variable()?;
                                out.add(v);
                            }
                            Token::Char(b'"') => {
                                self.take();
                                break;
                            }
                            _ => {
                                return Err((opened, "a double quote that is never closed".into()));
                            }
                        }
                    }
                }
                _ => return Ok(out),
            }
        }
    }

    fn variable(&mut self) -> Result<Piece, Failure> {
        const WHY: &str = "${ without a name and its closing }";
        self.take();
        let Token::VarName(name) = self.peek().token.clone() else {
            return Err(self.unexpected(WHY));
        };
        self.take();
        let mut fallback = Piece::default();
        if self.peek().token == Token::Fallback {
            let at = self.take().start;
            self.depth += 1;
            if self.depth > MAX_NESTING {
                return Err((at, "too many ${ inside each other".into()));
            }
            fallback = self.pieces(true)?;
            self.depth -= 1;
        }
        self.expect(b'}', WHY)?;
        let name = String::from_utf8_lossy(&name).into_owned();
        if let Some((value, unresolved)) = self.own.get(&name).or_else(|| self.known.get(&name)) {
            return Ok(Piece {
                text: value.clone().into_bytes(),
                unresolved: unresolved.clone(),
            });
        }
        // The environment may set it: the fallback is only what it is without that.
        fallback.unresolved.insert(0, name);
        Ok(fallback)
    }
}

/// PHP's error level constants, which `error_reporting` is written with. PHP looks up any
/// constant here; no other kind is used for the settings phpharden judges.
fn error_level(name: &str) -> Option<i32> {
    Some(match name {
        "E_ERROR" => 1,
        "E_WARNING" => 2,
        "E_PARSE" => 4,
        "E_NOTICE" => 8,
        "E_CORE_ERROR" => 16,
        "E_CORE_WARNING" => 32,
        "E_COMPILE_ERROR" => 64,
        "E_COMPILE_WARNING" => 128,
        "E_USER_ERROR" => 256,
        "E_USER_WARNING" => 512,
        "E_USER_NOTICE" => 1024,
        "E_STRICT" => 2048,
        "E_RECOVERABLE_ERROR" => 4096,
        "E_DEPRECATED" => 8192,
        "E_USER_DEPRECATED" => 16384,
        "E_ALL" => 30719,
        _ => return None,
    })
}

/// PHP's own test for a boolean setting (zend_ini_parse_bool): "true", "yes" and "on" in any
/// case are true; anything else counts as its leading number, so "0", "" and "x" are false.
pub fn truthy(v: &str) -> bool {
    let t = v.trim();
    if ["true", "yes", "on"]
        .iter()
        .any(|w| t.eq_ignore_ascii_case(w))
    {
        return true;
    }
    leading_number(t) != 0
}

/// The number at the start of a value, as C's atoi reads it (0 when there is none).
pub fn leading_number(v: &str) -> i64 {
    let t = v.trim_start();
    let (sign, digits) = match t.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, t.strip_prefix('+').unwrap_or(t)),
    };
    let n: String = digits
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .take(18)
        .collect();
    n.parse::<i64>().map(|x| x * sign).unwrap_or(0)
}

/// A size such as "2M", "512K", "1G" or "8388608", in bytes (PHP's zend_atol).
pub fn size(v: &str) -> i64 {
    let t = v.trim();
    let n = leading_number(t);
    match t.chars().last().map(|c| c.to_ascii_lowercase()) {
        Some('k') => n.saturating_mul(1 << 10),
        Some('m') => n.saturating_mul(1 << 20),
        Some('g') => n.saturating_mul(1 << 30),
        _ => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Parsed {
        super::parse(text, Reader::PhpIni, &Known::new())
    }

    fn one(text: &str) -> Entry {
        let p = parse(text);
        assert_eq!(p.problem, None);
        p.entries.into_iter().next().unwrap()
    }

    #[test]
    fn booleans_comments_and_quotes() {
        assert_eq!(one("display_errors = Off").value, "");
        assert_eq!(one("display_errors = On ; comment").value, "1");
        assert_eq!(one("display_errors=yes").value, "1");
        assert_eq!(one("display_errors = stderr").value, "stderr");
        assert_eq!(one("x = None").value, "");
        assert_eq!(one("x = NULL").value, "");
        assert_eq!(
            one("x = online").value,
            "online",
            "a word that starts like a keyword stays"
        );
        assert_eq!(
            one("x = \"Off\"").value,
            "Off",
            "quoted words are not booleans"
        );
        assert_eq!(one("x = 'a;b'").value, "a;b");
        assert_eq!(one("x = \"a;b\" ; c").value, "a;b");
        assert_eq!(one("x = .php .phar   \n").value, ".php .phar");
        assert_eq!(one("x = \"say \\\"hi\\\"\"").value, "say \"hi\"");
        assert_eq!(one("x =").value, "");
        let e = one("session.save_path = \"${HOME}/sessions\"");
        assert_eq!(e.value, "/sessions");
        assert_eq!(e.unresolved, ["HOME"]);
        assert_eq!(e.raw, "\"${HOME}/sessions\"");
    }

    #[test]
    fn sections_lines_and_problems() {
        let p = parse(
            "; top\n[PHP]\na = 1\n\n[PATH=/var/www/x/]\na = 0\n[HOST=Example.com]\nb = 2\n[PHP]\nc = 3\nbad = \"open\nd = 4\n",
        );
        let keys: Vec<(&str, &Section, usize)> = p
            .entries
            .iter()
            .map(|e| (e.key.as_str(), &e.section, e.line))
            .collect();
        assert_eq!(keys[0], ("a", &Section::Named("PHP".into()), 3));
        assert_eq!(keys[1], ("a", &Section::Path("/var/www/x".into()), 6));
        assert_eq!(keys[2], ("b", &Section::Host("example.com".into()), 8));
        // A plain section does not end a special one (main/php_ini.c).
        assert_eq!(keys[3], ("c", &Section::Host("example.com".into()), 10));
        assert_eq!(keys.len(), 4);
        assert_eq!(
            p.problem,
            Some((11, "a double quote that is never closed".to_string()))
        );
    }

    #[test]
    fn multi_line_strings_and_offsets() {
        let p = parse("x = \"a\nb\"\nphp_admin_value[display_errors] = off\r\n");
        assert_eq!(p.entries[0].value, "a\nb");
        assert_eq!(p.entries[1].key, "php_admin_value[display_errors]");
        assert_eq!(p.entries[1].value, "");
        assert_eq!(p.entries[1].line, 3);
    }

    #[test]
    fn numbers_and_truth() {
        assert!(truthy("1") && truthy("On") && truthy("TRUE") && truthy("2"));
        assert!(!truthy("") && !truthy("0") && !truthy("off") && !truthy("stderr"));
        assert_eq!(size("2M"), 2 << 20);
        assert_eq!(size("512k"), 512 << 10);
        assert_eq!(size("100"), 100);
        assert_eq!(leading_number("-1"), -1);
        assert_eq!(leading_number("0660"), 660);
    }

    #[test]
    fn the_files_php_ships_are_read_without_problems() {
        for (name, text) in [
            (
                "php.ini-production",
                include_str!("../tests/data/php.ini-production"),
            ),
            (
                "php.ini-development",
                include_str!("../tests/data/php.ini-development"),
            ),
        ] {
            let p = parse(text);
            assert_eq!(p.problem, None, "{name}");
            let get = |k: &str| {
                p.entries
                    .iter()
                    .rfind(|e| {
                        e.key == k && matches!(e.section, Section::Global | Section::Named(_))
                    })
                    .map(|e| e.value.clone())
            };
            let production = name.ends_with("production");
            assert_eq!(
                get("display_errors").as_deref(),
                Some(if production { "" } else { "1" }),
                "{name}"
            );
            assert_eq!(get("expose_php").as_deref(), Some("1"));
            assert_eq!(get("session.use_strict_mode").as_deref(), Some("0"));
            assert_eq!(
                get("zend.assertions").as_deref(),
                Some(if production { "-1" } else { "1" })
            );
        }
    }

    #[test]
    fn a_variable_is_an_earlier_setting_then_the_environment() {
        let p =
            parse("base = /srv\nopen_basedir = ${base}/a:${EXTRA:-/tmp}\nx = ${open_basedir}\n");
        assert_eq!(p.entries[1].value, "/srv/a:/tmp");
        assert_eq!(p.entries[1].unresolved, ["EXTRA"]);
        assert_eq!(p.entries[2].unresolved, ["EXTRA"], "unknown stays unknown");
        // .user.ini sees php.ini's settings, not its own.
        let known = Known::from([("base".to_string(), ("/etc".to_string(), vec![]))]);
        let p = super::parse("base = /srv\nx = ${base}\n", Reader::UserIni, &known);
        assert_eq!(p.entries[1].value, "/etc");
    }

    #[test]
    fn a_name_alone_is_nothing_to_php_and_an_error_to_fpm() {
        assert!(parse("display_errors\n").entries.is_empty());
        let p = super::parse("[www]\nuser\nlisten = 9000\n", Reader::Fpm, &Known::new());
        assert_eq!((p.entries.len(), p.problem.unwrap().0), (0, 2));
    }

    #[test]
    fn fpm_reads_line_by_line_and_has_no_special_sections() {
        let p = super::parse(
            "[pathfinder]\nuser = a\n\nprefix = /srv/$pool\nx = \"a\nb\"\n",
            Reader::Fpm,
            &Known::new(),
        );
        assert_eq!(p.entries[1].section, Section::Named("pathfinder".into()));
        assert_eq!(
            (p.entries[1].value.as_str(), p.entries[1].line),
            ("/srv/$pool", 4)
        );
        assert_eq!(p.problem.unwrap().0, 5);
    }

    #[test]
    fn a_problem_never_shows_the_value() {
        let p = parse("mysqli.default_pw = ab=secret\nx = 1\n");
        assert_eq!(p.entries.len(), 1);
        let (line, why) = p.problem.unwrap();
        assert!(line == 1 && !why.contains("secret"), "{why}");
        let p = parse("x = on secret\n");
        assert!(!p.problem.unwrap().1.contains("secret"));
    }

    #[test]
    fn an_unclosed_single_quote_ends_the_file_silently() {
        let p = parse("a = x'\ndisplay_errors = Off\n");
        assert_eq!((p.entries.len(), p.entries[0].value.as_str()), (1, "x"));
        let (line, why) = p.problem.unwrap();
        assert!(line == 1 && why.contains("does not even warn"), "{why}");
        assert_eq!(parse("a = ''\nb = 1\n").entries.len(), 2);
    }

    #[test]
    fn hostile_files_end_quickly() {
        assert_eq!(parse(&"a=1\n".repeat(1_000_000)).entries.len(), 1_000_000);
        for text in ["(", "~", "${A:-", "\"", "'", "[", "$\\", "a[", "=", "\\"] {
            parse(&format!("x = {}", text.repeat(100_000)));
            parse(&text.repeat(100_000));
        }
    }

    /// Each line: the file, what parse_ini_string gave (null for a syntax error), and what
    /// get_cfg_var gave for a php.ini with that text (null where it was not asked).
    #[test]
    fn reads_what_a_real_php_reads() {
        let cases = include_str!("../tests/data/ini-cases.jsonl");
        let mut n = 0;
        for line in cases.lines() {
            compare(line);
            n += 1;
        }
        assert!(n > 1000);
    }

    /// More cases than are kept in the repository: PHPHARDEN_INI_CASES names the file.
    #[test]
    fn reads_what_a_real_php_reads_in_a_file_given() {
        if let Ok(path) = std::env::var("PHPHARDEN_INI_CASES") {
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .for_each(compare);
        }
    }

    fn compare(line: &str) {
        type Map = BTreeMap<String, serde_json::Value>;
        let (text, strings, config): (String, Option<Map>, Option<Map>) =
            serde_json::from_str(line).unwrap();
        let p = parse(&text);
        if config.is_none() {
            let error = p
                .problem
                .as_ref()
                .is_some_and(|(_, why)| !why.contains("not even warn"));
            assert_eq!(error, strings.is_none(), "{text:?}: {:?}", p.problem);
        }
        // Settings with an [offset] make arrays, which only the names show here.
        let mut got: BTreeMap<&str, &str> = BTreeMap::new();
        for e in &p.entries {
            if matches!(e.section, Section::Global | Section::Named(_)) {
                got.insert(&e.key, &e.value);
            }
        }
        for (key, want) in strings.iter().chain(&config).flatten() {
            if let Some(want) = want.as_str() {
                assert_eq!(got.get(key.as_str()), Some(&want), "{key:?} in {text:?}");
            } else if want.is_null() {
                assert!(!got.contains_key(key.as_str()), "{key:?} in {text:?}");
            }
        }
    }
}
