use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "apache2-status",
    version,
    about = "CLI diagnostic utility for Apache2 on Debian/Ubuntu",
    long_about = None
)]
pub struct Config {
    /// Output format: human or json
    #[arg(short = 'f', long = "format", default_value = "human")]
    pub format: String,

    /// Per-source timeout in seconds
    #[arg(short = 't', long = "timeout", default_value = "5")]
    pub timeout: u64,

    /// Disable ANSI colors in human output
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Override auto-detected Apache port
    #[arg(long = "port")]
    pub port: Option<u16>,

    /// Comma-separated list of sources to enable
    /// (mod_status, systemctl, ps, ss, error_log)
    #[arg(long = "sources")]
    pub sources: Option<String>,

    /// Always print hint on how to enable mod_status
    #[arg(long = "hint")]
    pub hint: bool,

    /// Show raw data from each source
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
}

impl Config {
    pub fn source_enabled(&self, name: &str) -> bool {
        match &self.sources {
            None => true,
            Some(list) => list.split(',').any(|s| s.trim().eq_ignore_ascii_case(name)),
        }
    }

    pub fn is_json(&self) -> bool {
        self.format.eq_ignore_ascii_case("json")
    }
}
