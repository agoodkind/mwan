//! Transport for the `send-email` JSON protocol (`application/vnd.send-email+json`).

use crate::config::MailConfig;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde::Serialize;
use std::fs;
use std::fs::File;
use std::io;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

/// Maximum rendered width in pixels for inline images in the `send-email` stylesheet.
const IMAGE_WIDTH: u64 = 760;

/// Combined raw byte budget across all inline images and file attachments.
pub const MAX_ATTACHMENT_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum time allowed for the `send-email` subprocess before killing it.
const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(70);

/// Maximum stderr bytes retained from the `send-email` subprocess for error diagnostics.
const MAX_STDERR_BYTES: u64 = 16_384;

/// Maximum characters preserved in the sanitized subprocess error summary.
const MAX_DETAIL_CHARS: usize = 768;

/// Structured content block accepted by `application/vnd.send-email+json`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "Kind", rename_all = "lowercase")]
pub enum Block {
    Text {
        #[serde(rename = "Text")]
        text: String,
    },
    Table {
        #[serde(rename = "Table")]
        table: Table,
    },
    Html {
        #[serde(rename = "HTML")]
        html: String,
        #[serde(rename = "Text")]
        text: String,
    },
}

/// Tabular report block rendered by `send-email`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Table {
    pub caption: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Block {
    /// Construct a plain-text paragraph block.
    pub fn text(s: &str) -> Self {
        Self::Text { text: s.to_owned() }
    }

    /// Construct a structured table block.
    pub fn table(caption: &str, headers: &[&str], rows: Vec<Vec<String>>) -> Self {
        Self::Table {
            table: Table {
                caption: caption.to_owned(),
                headers: headers.iter().map(|header| (*header).to_owned()).collect(),
                rows,
            },
        }
    }

    /// Construct an inline PNG `<img>` HTML block referencing `cid:<filename>`.
    pub fn sized_image(path: &Path, alt: &str, (width, height): (u32, u32)) -> Result<Self> {
        ensure!(width > 0 && height > 0, "empty inline image");
        let scaled_height = u64::from(height) * IMAGE_WIDTH / u64::from(width);
        let name = filename(path)?;
        ensure!(
            name.ends_with(".png") && !alt.trim().is_empty(),
            "invalid inline image"
        );
        let label = alt
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        Ok(Self::Html {
            html: format!(
                r#"<img src="cid:{name}" width="{IMAGE_WIDTH}" height="{scaled_height}" alt="{label}" style="display:block;width:100%;max-width:{IMAGE_WIDTH}px;height:auto;margin:12px 0">"#
            ),
            text: alt.to_owned(),
        })
    }
}

fn filename(path: &Path) -> Result<&str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("missing attachment name")?;
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid attachment name"
    );
    Ok(name)
}

/// Write an RFC 5322 header block and `application/vnd.send-email+json` payload to `out`.
pub fn write_message(
    mut out: impl Write,
    caller: &str,
    to: &str,
    subject: &str,
    blocks: &[Block],
    files: &[PathBuf],
) -> Result<()> {
    ensure!(!caller.trim().is_empty(), "invalid mail caller");
    ensure!(
        !subject.contains(['\r', '\n']) && !subject.trim().is_empty(),
        "invalid subject"
    );
    ensure!(
        to.contains('@') && !to.contains(['\r', '\n']),
        "invalid recipient"
    );
    ensure!(!blocks.is_empty(), "missing report content");

    write!(
        out,
        "To: {to}\r\nSubject: {subject}\r\nContent-Type: application/vnd.send-email+json\r\n\r\n"
    )?;
    out.write_all(br#"{"Caller":"#)?;
    serde_json::to_writer(&mut out, caller)?;
    out.write_all(br#","Content":"#)?;
    serde_json::to_writer(&mut out, blocks)?;

    let mut budget = MAX_ATTACHMENT_BYTES;
    for (field, inline) in [("Inlines", true), ("Attachments", false)] {
        write!(out, ",\"{field}\":[")?;
        let mut first = true;
        for path in files {
            let name = filename(path)?;
            if name.ends_with(".png") != inline {
                continue;
            }
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            let mime = if inline {
                "image/png"
            } else if name.ends_with(".zip") {
                "application/zip"
            } else {
                "text/plain"
            };
            let mut file =
                File::open(path).with_context(|| format!("open attachment {}", path.display()))?;
            let len = file.metadata()?.len();
            budget = budget
                .checked_sub(len)
                .context("attachments exceed 8 MiB budget")?;
            write!(
                out,
                "{{\"Filename\":\"{name}\",\"MIMEType\":\"{mime}\",\"Data\":\""
            )?;
            let mut encoder = base64::write::EncoderWriter::new(&mut out, &STANDARD);
            ensure!(
                io::copy(&mut file, &mut encoder)? == len,
                "attachment changed during delivery"
            );
            encoder.finish()?;
            drop(encoder);
            out.write_all(b"\"}")?;
        }
        out.write_all(b"]")?;
    }
    out.write_all(b"}\n")?;
    out.flush()?;
    Ok(())
}

fn sanitize_stderr(mut stderr: impl Read, key: &str, to: &str) -> io::Result<String> {
    // Drain the pipe even when the mailer exceeds the diagnostic limit.
    let mut bytes = Vec::new();
    stderr
        .by_ref()
        .take(MAX_STDERR_BYTES)
        .read_to_end(&mut bytes)?;
    if io::copy(&mut stderr, &mut io::sink())? > 0 {
        // Never retain a partial trailing line that might hold a truncated credential.
        bytes.truncate(bytes.iter().rposition(|b| *b == b'\n').unwrap_or(0));
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if !key.is_empty() {
        text = text.replace(key, "[redacted]");
    }
    for address in to.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        text = text.replace(address, "[recipient]");
    }
    let priority: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("Error: ") || line.starts_with("send to "))
        .collect();
    let detail = if !priority.is_empty() {
        priority.join(" / ")
    } else {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" / ")
    };
    Ok(detail
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DETAIL_CHARS)
        .collect())
}

fn parse_recipients(text: &str, path: &Path) -> Result<String> {
    let addresses: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    ensure!(
        !addresses.is_empty(),
        "no recipients configured in {}",
        path.display()
    );
    Ok(addresses.join(", "))
}

struct Envelope<'a> {
    caller: &'a str,
    to: &'a str,
    subject: &'a str,
    blocks: &'a [Block],
    files: &'a [PathBuf],
}

fn submit(mut cmd: Command, key: &str, envelope: &Envelope<'_>, timeout: Duration) -> Result<()> {
    let mut child = cmd
        .env("SMTP2GO_API_KEY", key)
        .args(["-oi", "-t"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("start send-email subprocess")?;
    let stdin = child.stdin.take().context("send-email stdin unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("send-email stderr unavailable")?;

    std::thread::scope(|scope| -> Result<()> {
        let reader = scope.spawn(|| sanitize_stderr(stderr, key, envelope.to));
        let writer = scope.spawn(move || {
            write_message(
                io::BufWriter::new(stdin),
                envelope.caller,
                envelope.to,
                envelope.subject,
                envelope.blocks,
                envelope.files,
            )
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("send-email timed out after {}s", timeout.as_secs());
            }
            std::thread::sleep(Duration::from_millis(50));
        };

        let written = writer
            .join()
            .map_err(|_| anyhow::anyhow!("mail serialization thread panicked"))?;
        let detail = reader
            .join()
            .map_err(|_| anyhow::anyhow!("send-email stderr reader thread panicked"))??;

        if !status.success() {
            let failure = if detail.is_empty() {
                format!("send-email failed ({status})")
            } else {
                format!("send-email failed ({status}): {detail}")
            };
            written.context(failure.clone())?;
            bail!("{failure}");
        }
        written
    })
}

/// Deliver a structured report through the configured `send-email` binary.
pub fn send(
    cfg: &MailConfig,
    to_override: Option<&str>,
    subject: &str,
    blocks: &[Block],
    files: &[PathBuf],
) -> Result<()> {
    let raw_key = fs::read_to_string(&cfg.api_key_file)
        .with_context(|| format!("read SMTP2GO API key from {}", cfg.api_key_file.display()))?;
    let key = raw_key.trim();
    ensure!(
        !key.is_empty(),
        "SMTP2GO API key file {} is empty",
        cfg.api_key_file.display()
    );

    let to = match to_override {
        Some(address) => address.trim().to_owned(),
        None => {
            let text = fs::read_to_string(&cfg.recipients_file).with_context(|| {
                format!("read recipients from {}", cfg.recipients_file.display())
            })?;
            parse_recipients(&text, &cfg.recipients_file)?
        }
    };

    let mut cmd = Command::new(&cfg.sendmail_path);
    cmd.env_clear()
        .env("GOMEMLIMIT", "32MiB")
        .env("GOMAXPROCS", "1");

    let envelope = Envelope {
        caller: &cfg.caller,
        to: &to,
        subject,
        blocks,
        files,
    };
    submit(cmd, key, &envelope, SUBPROCESS_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::os::unix::fs::PermissionsExt;

    fn write_executable(path: &Path, script: &str) -> Result<()> {
        fs::write(path, script)?;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
        Ok(())
    }

    fn write_tiny_png(path: &Path) -> Result<()> {
        let mut encoder = png::Encoder::new(File::create(path)?, 2, 1);
        encoder.set_color(png::ColorType::Rgb);
        encoder
            .write_header()?
            .write_image_data(&[10, 20, 30, 40, 50, 60])?;
        Ok(())
    }

    #[test]
    fn sanitize_stderr_redacts_credentials_and_recipients() -> Result<()> {
        let input = b"level=INFO start\nError: send to a@example.org: rejected super-secret-key\nsend to b@example.org: timeout\n";
        let sanitized = sanitize_stderr(
            &input[..],
            "super-secret-key",
            "a@example.org, b@example.org",
        )?;
        assert_eq!(
            sanitized,
            "Error: send to [recipient]: rejected [redacted] / send to [recipient]: timeout"
        );
        assert!(!sanitized.contains("super-secret-key"));
        assert!(!sanitized.contains("a@example.org"));
        assert!(!sanitized.contains("b@example.org"));
        Ok(())
    }

    #[test]
    fn write_message_formats_headers_json_inlines_and_attachments() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let png_path = dir.path().join("latency.png");
        let zip_path = dir.path().join("diagnostics.zip");
        write_tiny_png(&png_path)?;
        fs::write(&zip_path, b"abcde")?;

        let blocks = [
            Block::text("Daily summary"),
            Block::table("Traffic", &["Path"], vec![vec!["Cloudflare".to_owned()]]),
            Block::sized_image(&png_path, "Delivery <counts>", (2, 1))?,
        ];
        let files = [png_path.clone(), zip_path];

        let mut out = Vec::new();
        write_message(
            &mut out,
            "mwan-monitoring",
            "one@example.com",
            "Daily report",
            &blocks,
            &files,
        )?;

        let raw = std::str::from_utf8(&out)?;
        let Some((headers, body)) = raw.split_once("\r\n\r\n") else {
            panic!("missing RFC 5322 header separator");
        };
        assert!(headers.contains("To: one@example.com"));
        assert!(headers.contains("Subject: Daily report"));
        assert!(headers.contains("Content-Type: application/vnd.send-email+json"));

        let parsed: serde_json::Value = serde_json::from_str(body)?;
        assert_eq!(parsed["Caller"], "mwan-monitoring");
        assert_eq!(parsed["Content"][0]["Kind"], "text");
        assert_eq!(parsed["Content"][1]["Table"]["Headers"][0], "Path");
        let Some(html) = parsed["Content"][2]["HTML"].as_str() else {
            panic!("expected HTML string in sized_image block");
        };
        assert!(html.contains(r#"src="cid:latency.png" width="760" height="380""#));
        assert!(html.contains("Delivery &lt;counts&gt;"));

        assert_eq!(parsed["Inlines"][0]["Filename"], "latency.png");
        assert_eq!(parsed["Inlines"][0]["MIMEType"], "image/png");
        let Some(inline_b64) = parsed["Inlines"][0]["Data"].as_str() else {
            panic!("expected inline base64 data");
        };
        assert_eq!(STANDARD.decode(inline_b64)?, fs::read(&png_path)?);

        assert_eq!(parsed["Attachments"][0]["Filename"], "diagnostics.zip");
        assert_eq!(parsed["Attachments"][0]["MIMEType"], "application/zip");
        assert_eq!(parsed["Attachments"][0]["Data"], "YWJjZGU=");

        for (to, subject) in [
            ("one@example.com", "bad\r\nTo: injected@example.com"),
            ("one@example.com\r\nCc: two@example.com", "Daily report"),
        ] {
            assert!(
                write_message(io::sink(), "mwan-monitoring", to, subject, &blocks, &files).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn send_invokes_stub_sendmail_with_expected_env_args_and_payload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let capture_path = dir.path().join("captured.msg");
        let meta_path = dir.path().join("captured.meta");
        let stub_path = dir.path().join("stub-sendmail.sh");
        let key_path = dir.path().join("api.key");
        let recipients_path = dir.path().join("recipients.txt");
        let png_path = dir.path().join("chart.png");
        let zip_path = dir.path().join("bundle.zip");

        fs::write(&key_path, "secret-token-123\n")?;
        fs::write(
            &recipients_path,
            "# alert recipients\nops@example.com\n\nnet@example.com\n",
        )?;
        write_tiny_png(&png_path)?;
        fs::write(&zip_path, b"zip-payload")?;

        let script = format!(
            "#!/bin/sh\nprintf 'ARGS=%s\\nGOMEMLIMIT=%s\\nGOMAXPROCS=%s\\nKEY=%s\\n' \"$*\" \"$GOMEMLIMIT\" \"$GOMAXPROCS\" \"$SMTP2GO_API_KEY\" > '{}'\ncat > '{}'\n",
            meta_path.display(),
            capture_path.display()
        );
        write_executable(&stub_path, &script)?;

        let cfg = MailConfig {
            sendmail_path: stub_path,
            api_key_file: key_path,
            recipients_file: recipients_path,
            caller: "mwan-monitoring".to_owned(),
        };
        let blocks = [
            Block::text("Incident opened"),
            Block::sized_image(&png_path, "WAN latency", (1600, 800))?,
        ];
        send(
            &cfg,
            None,
            "WAN outage detected",
            &blocks,
            &[png_path, zip_path],
        )?;

        let meta = fs::read_to_string(&meta_path)?;
        assert!(meta.contains("ARGS=-oi -t\n"));
        assert!(meta.contains("GOMEMLIMIT=32MiB\n"));
        assert!(meta.contains("GOMAXPROCS=1\n"));
        assert!(meta.contains("KEY=secret-token-123\n"));

        let captured = fs::read_to_string(&capture_path)?;
        let Some((headers, body)) = captured.split_once("\r\n\r\n") else {
            panic!("missing header/body separator in captured message");
        };
        assert!(headers.contains("To: ops@example.com, net@example.com"));
        assert!(headers.contains("Subject: WAN outage detected"));
        assert!(headers.contains("Content-Type: application/vnd.send-email+json"));

        let payload: serde_json::Value = serde_json::from_str(body)?;
        assert_eq!(payload["Caller"], "mwan-monitoring");
        assert_eq!(payload["Inlines"][0]["Filename"], "chart.png");
        assert_eq!(payload["Attachments"][0]["Filename"], "bundle.zip");
        let Some(html) = payload["Content"][1]["HTML"].as_str() else {
            panic!("expected HTML in image block");
        };
        assert!(html.contains(r#"src="cid:chart.png""#));
        Ok(())
    }

    #[test]
    fn send_redacts_api_key_and_recipients_on_nonzero_exit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let stub_path = dir.path().join("fail-sendmail.sh");
        let key_path = dir.path().join("api.key");
        let recipients_path = dir.path().join("recipients.txt");

        fs::write(&key_path, "top-secret-api-key")?;
        fs::write(&recipients_path, "alice@example.com\nbob@example.com\n")?;

        let script = "#!/bin/sh\ncat >/dev/null\nprintf 'level=INFO sending\\nError: send to alice@example.com: auth failed for %s\\nsend to bob@example.com: aborted\\n' \"$SMTP2GO_API_KEY\" >&2\nexit 1\n";
        write_executable(&stub_path, script)?;

        let cfg = MailConfig {
            sendmail_path: stub_path,
            api_key_file: key_path,
            recipients_file: recipients_path,
            caller: "mwan-monitoring".to_owned(),
        };
        let blocks = [Block::text("Alert body")];
        let err = match send(&cfg, None, "Test failure", &blocks, &[]) {
            Ok(()) => panic!("expected send to fail on non-zero exit"),
            Err(err) => format!("{err:#}"),
        };

        assert!(!err.contains("top-secret-api-key"), "leaked API key: {err}");
        assert!(
            !err.contains("alice@example.com"),
            "leaked recipient: {err}"
        );
        assert!(!err.contains("bob@example.com"), "leaked recipient: {err}");
        assert!(err.contains("[redacted]"), "missing key placeholder: {err}");
        assert!(
            err.contains("[recipient]"),
            "missing recipient placeholder: {err}"
        );
        Ok(())
    }

    #[test]
    fn send_rejects_attachments_over_8_mib_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let big_file = dir.path().join("huge.bin");
        let file = File::create(&big_file)?;
        file.set_len(MAX_ATTACHMENT_BYTES + 1)?;
        let blocks = [Block::text("Summary")];
        let err = match write_message(
            io::sink(),
            "mwan-monitoring",
            "ops@example.com",
            "Too large",
            &blocks,
            &[big_file],
        ) {
            Ok(()) => panic!("expected 8 MiB budget error"),
            Err(err) => format!("{err:#}"),
        };
        assert!(err.contains("8 MiB"));
        Ok(())
    }
}
