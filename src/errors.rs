use std::fmt;

#[derive(Debug, Clone)]
pub enum SourceError {
    Timeout,
    PermissionDenied(String),
    NotFound(String),
    ParseError(String),
    CommandFailed(String),
    HttpError(u16, String),
    Io(String),
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceError::Timeout => write!(f, "Timed out"),
            SourceError::PermissionDenied(s) => write!(f, "Permission denied: {s}"),
            SourceError::NotFound(s) => write!(f, "Not found: {s}"),
            SourceError::ParseError(s) => write!(f, "Parse error: {s}"),
            SourceError::CommandFailed(s) => write!(f, "Command failed: {s}"),
            SourceError::HttpError(code, s) => write!(f, "HTTP {code}: {s}"),
            SourceError::Io(s) => write!(f, "I/O error: {s}"),
        }
    }
}

impl From<std::io::Error> for SourceError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            SourceError::PermissionDenied(e.to_string())
        } else if e.kind() == std::io::ErrorKind::NotFound {
            SourceError::NotFound(e.to_string())
        } else {
            SourceError::Io(e.to_string())
        }
    }
}
