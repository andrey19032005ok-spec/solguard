//! Terminal (ariadne) and JSON reporting.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use ariadne::{Color, Label, Report, ReportKind, Source};
use colored::Colorize;
use serde::Serialize;
use serde_json::{json, Value};

use crate::detector::{Detector, Finding, Severity, Summary};
use crate::sema::AnalysisContext;
use crate::source;

/// A successfully parsed file together with its findings and semantic model.
pub struct ScannedFile {
    pub path: PathBuf,
    pub source: String,
    pub findings: Vec<Finding>,
    pub context: AnalysisContext,
}

/// Renders findings as annotated source snippets.
pub fn print_pretty(
    files: &[ScannedFile],
    summary: &Summary,
    detectors: &[Box<dyn Detector>],
    elapsed: Duration,
) -> Result<()> {
    let detector_list = detectors
        .iter()
        .map(|detector| {
            format!(
                "{} [{}] ({})",
                detector.name(),
                detector.severity(),
                detector.id()
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    println!(
        "{}",
        format!("solguard v{}", env!("CARGO_PKG_VERSION"))
            .bold()
            .cyan()
    );
    println!("{}", "Solidity static analyzer".dimmed());
    println!("{} {}", "rules:".dimmed(), detector_list.dimmed());
    println!();

    for file in files {
        if file.findings.is_empty() {
            continue;
        }

        println!(
            "\n{} {}",
            "FILE".bold().cyan(),
            file.path.display().to_string().bold()
        );

        let source_id = file.path.display().to_string();
        let total_chars = file.source.chars().count();
        if total_chars == 0 {
            continue;
        }

        for finding in &file.findings {
            let span = char_span(
                &file.source,
                finding.byte_offset,
                finding.byte_end,
                total_chars,
            );

            let mut builder = Report::build(
                report_kind(finding.severity),
                (source_id.clone(), span.clone()),
            )
            .with_code(finding.rule_id.as_str())
            .with_message(display_title(finding))
            .with_label(
                Label::new((source_id.clone(), span))
                    .with_message(&finding.description)
                    .with_color(severity_color(finding.severity)),
            );

            for related in &finding.secondary_spans {
                let related_span = char_span(
                    &file.source,
                    related.byte_offset,
                    related.byte_end,
                    total_chars,
                );
                builder = builder.with_label(
                    Label::new((source_id.clone(), related_span))
                        .with_message(&related.message)
                        .with_color(Color::Yellow),
                );
            }

            let report = builder.with_help(&finding.recommendation).finish();

            report
                .print((source_id.clone(), Source::from(file.source.as_str())))
                .with_context(|| {
                    format!("failed to render a report for {}", file.path.display())
                })?;
            println!();

            if let Some(reason) = &finding.ai_reason {
                println!("{} {}", "AI:".bold().magenta(), reason.as_str().dimmed());
            }
            if let Some(patch) = &finding.ai_patch {
                render_patch(patch);
            }
            if let Some(poc) = &finding.ai_poc {
                render_poc(poc);
            }
            if let Some(verified) = finding.poc_verified {
                let badge = if verified {
                    "[POC: VERIFIED]".green().bold().to_string()
                } else {
                    "[POC: UNVERIFIED]".red().bold().to_string()
                };
                println!("{badge}");
                if let Some(reason) = &finding.poc_reason {
                    println!("{} {}", "POC:".bold(), reason.dimmed());
                }
            }
        }
    }

    println!();
    println!(
        "{} {} file(s) in {:.2}s",
        "Scanned".bold(),
        files.len(),
        elapsed.as_secs_f64()
    );

    if summary.total == 0 {
        println!("{}", "No findings.".green().bold());
    } else {
        println!(
            "{} {} finding(s): {} critical, {} high, {} medium, {} low",
            "Found".bold(),
            summary.total,
            summary.critical.to_string().red().bold(),
            summary.high.to_string().red(),
            summary.medium.to_string().yellow(),
            summary.low.to_string().cyan(),
        );
    }

    Ok(())
}

/// Emits a stable, machine-readable JSON document. No ANSI codes, no prose.
pub fn print_json(
    files: &[ScannedFile],
    summary: &Summary,
    workspace: Option<&Path>,
) -> Result<()> {
    #[derive(Serialize)]
    struct JsonReport<'a> {
        tool: &'static str,
        version: &'static str,
        workspace: Option<&'a str>,
        files_scanned: usize,
        summary: &'a Summary,
        findings: Vec<&'a Finding>,
    }

    let findings = files
        .iter()
        .flat_map(|file| file.findings.iter())
        .collect::<Vec<_>>();
    let workspace_display = workspace.map(|path| path.to_string_lossy());

    let report = JsonReport {
        tool: "solguard",
        version: env!("CARGO_PKG_VERSION"),
        workspace: workspace_display.as_deref(),
        files_scanned: files.len(),
        summary,
        findings,
    };

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn report_kind(severity: Severity) -> ReportKind<'static> {
    match severity {
        Severity::Critical => ReportKind::Custom("CRITICAL", Color::Red),
        Severity::High => ReportKind::Custom("HIGH", Color::Red),
        Severity::Medium => ReportKind::Custom("MEDIUM", Color::Yellow),
        Severity::Low => ReportKind::Custom("LOW", Color::Cyan),
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical | Severity::High => Color::Red,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Cyan,
    }
}

fn display_title(finding: &Finding) -> String {
    match finding.ai_status.as_deref() {
        Some("confirmed") => format!("[AI: CONFIRMED] {}", finding.title),
        Some("filtered") => format!("[AI: FILTERED] {}", finding.title),
        _ => finding.title.clone(),
    }
}

fn render_patch(patch: &str) {
    println!("{}", "AI proposed fix:".bold().green());
    for line in patch.lines() {
        if line.starts_with("@@") {
            println!("{}", line.cyan());
        } else if line.starts_with('+') {
            println!("{}", line.green());
        } else if line.starts_with('-') {
            println!("{}", line.red());
        } else {
            println!("{}", line.dimmed());
        }
    }
    println!();
}

fn render_poc(poc: &str) {
    println!("{}", "AI Foundry PoC:".bold().magenta());
    for line in poc.lines() {
        println!("{}", line.dimmed());
    }
    println!();
}

/// Emits SARIF v2.1.0 with rule metadata, precise regions and related locations.
pub fn print_sarif(
    files: &[ScannedFile],
    detectors: &[Box<dyn Detector>],
    root: &Path,
) -> Result<()> {
    let document = build_sarif(files, detectors, root)?;
    println!("{}", serde_json::to_string_pretty(&document)?);
    Ok(())
}

/// Builds the SARIF document so the HTTP server can return it in a scan report.
pub fn build_sarif(
    files: &[ScannedFile],
    detectors: &[Box<dyn Detector>],
    root: &Path,
) -> Result<Value> {
    let mut rules = BTreeMap::<String, Value>::new();

    for detector in detectors {
        rules.insert(
            detector.id().to_owned(),
            json!({
                "id": detector.id(),
                "name": detector.name(),
                "shortDescription": { "text": detector.name() },
                "defaultConfiguration": { "level": detector.severity().as_sarif_level() },
            }),
        );
    }

    let mut results = Vec::new();
    for file in files {
        for finding in &file.findings {
            if !rules.contains_key(&finding.rule_id) {
                rules.insert(
                    finding.rule_id.clone(),
                    json!({
                        "id": finding.rule_id,
                        "name": finding.title,
                        "shortDescription": { "text": finding.title },
                        "defaultConfiguration": { "level": finding.severity.as_sarif_level() },
                    }),
                );
            }

            let mut result = json!({
                "ruleId": finding.rule_id,
                "level": finding.severity.as_sarif_level(),
                "message": { "text": format!("{}: {}", finding.title, finding.description) },
                "locations": [{
                    "physicalLocation": sarif_location(
                        &finding.file,
                        root,
                        finding.line,
                        finding.column,
                        finding.end_line,
                        finding.end_column,
                    )
                }],
            });

            if !finding.secondary_spans.is_empty() {
                result["relatedLocations"] = Value::Array(
                    finding
                        .secondary_spans
                        .iter()
                        .enumerate()
                        .map(|(index, span)| {
                            json!({
                                "id": index + 1,
                                "message": { "text": span.message },
                                "physicalLocation": sarif_location(
                                    &finding.file,
                                    root,
                                    span.line,
                                    span.column,
                                    span.end_line,
                                    span.end_column,
                                ),
                            })
                        })
                        .collect(),
                );
            }

            let mut properties = json!({
                "precision": finding.confidence.as_sarif_precision(),
            });
            if let Some(status) = &finding.ai_status {
                properties["aiStatus"] = json!(status);
                properties["aiReason"] = json!(finding.ai_reason);
            }
            result["properties"] = properties;

            results.push(result);
        }
    }

    let document = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "solguard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "columnKind": "unicodeCodePoints",
            "results": results,
        }]
    });

    Ok(document)
}

fn sarif_location(
    file: &str,
    root: &Path,
    line: usize,
    column: usize,
    end_line: usize,
    end_column: usize,
) -> Value {
    json!({
        "artifactLocation": { "uri": sarif_uri(file, root) },
        "region": {
            "startLine": line.max(1),
            "startColumn": column.max(1),
            "endLine": end_line.max(1),
            "endColumn": end_column.max(1),
        }
    })
}

fn sarif_uri(file: &str, root: &Path) -> String {
    let path = Path::new(file);
    if let Ok(relative) = path.strip_prefix(root) {
        return encode_uri_path(&relative.to_string_lossy().replace('\\', "/"));
    }

    let normalized = file.replace('\\', "/");
    let encoded = encode_uri_path(&normalized);
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

fn encode_uri_path(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        let allowed =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if allowed {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Converts byte offsets to the character offsets ariadne expects, clamping to
/// a non-empty range inside the source.
fn char_span(
    source: &str,
    byte_offset: usize,
    byte_end: usize,
    total_chars: usize,
) -> std::ops::Range<usize> {
    let start = source::char_offset(source, byte_offset).min(total_chars - 1);
    let end = source::char_offset(source, byte_end)
        .max(start + 1)
        .min(total_chars);
    start..end
}

// ---------------------------------------------------------------------------
// Commercial audit report (Markdown + printable HTML)
// ---------------------------------------------------------------------------

pub fn build_markdown(
    files: &[ScannedFile],
    summary: &Summary,
    elapsed: Duration,
    metadata: Option<&str>,
    root: Option<&Path>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# SolGuard Security Audit\n");
    let _ = writeln!(
        out,
        "**Generated by:** solguard v{}  ",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        "**Scan time:** {:.2} ms  ",
        elapsed.as_secs_f64() * 1000.0
    );
    let _ = writeln!(out, "**Files scanned:** {}\n", files.len());
    if let Some(metadata) = metadata {
        let _ = writeln!(out, "**Target:** {metadata}\n");
    }

    let _ = writeln!(out, "## Executive Summary\n");
    let _ = writeln!(
        out,
        "The semantic analysis engine reviewed {} file(s) and identified **{}** finding(s): \
         {} critical, {} high, {} medium, and {} low.",
        files.len(),
        summary.total,
        summary.critical,
        summary.high,
        summary.medium,
        summary.low
    );
    if summary.total == 0 {
        let _ = writeln!(
            out,
            "\nNo reportable vulnerabilities were identified by the enabled rule set."
        );
    } else if summary.critical + summary.high > 0 {
        let _ = writeln!(
            out,
            "\nCritical/high findings require remediation before production deployment."
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### Severity Distribution\n");
    let _ = writeln!(out, "| Severity | Count |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(out, "| Critical | {} |", summary.critical);
    let _ = writeln!(out, "| High | {} |", summary.high);
    let _ = writeln!(out, "| Medium | {} |", summary.medium);
    let _ = writeln!(out, "| Low | {} |", summary.low);
    let _ = writeln!(out, "| **Total** | **{}** |\n", summary.total);

    let _ = writeln!(out, "### Files Audited\n");
    let _ = writeln!(out, "| File | Findings |");
    let _ = writeln!(out, "| --- | ---: |");
    for file in files {
        let _ = writeln!(
            out,
            "| `{}` | {} |",
            escape_markdown(&report_path(&file.path.display().to_string(), root)),
            file.findings.len()
        );
    }
    let _ = writeln!(out);

    if summary.total == 0 {
        return out;
    }

    let _ = writeln!(out, "## Detailed Findings\n");
    let mut index = 0;
    for file in files {
        for finding in &file.findings {
            index += 1;
            let _ = writeln!(
                out,
                "### {index}. {} - {}\n",
                finding.rule_id,
                escape_markdown(&finding.title)
            );
            let _ = writeln!(out, "| Field | Value |");
            let _ = writeln!(out, "| --- | --- |");
            let _ = writeln!(out, "| Severity | **{}** |", finding.severity);
            let _ = writeln!(out, "| Confidence | **{}** |", finding.confidence);
            if let Some(verified) = finding.poc_verified {
                let _ = writeln!(
                    out,
                    "| PoC | **{}** |",
                    if verified { "VERIFIED" } else { "UNVERIFIED" }
                );
            }
            let _ = writeln!(
                out,
                "| Location | `{}:{}:{}` |",
                escape_markdown(&report_path(&finding.file, root)),
                finding.line,
                finding.column
            );
            if let Some(contract) = &finding.contract {
                let _ = writeln!(out, "| Contract | `{}` |", escape_markdown(contract));
            }
            if let Some(function) = &finding.function {
                let _ = writeln!(out, "| Function | `{}` |", escape_markdown(function));
            }
            let _ = writeln!(out, "\n{}\n", finding.description);

            if let Some(chain) = call_chain(file, finding) {
                let _ = writeln!(out, "**Call graph:** {}\n", escape_markdown(&chain));
            }

            let _ = writeln!(out, "**Recommendation:** {}\n", finding.recommendation);

            let _ = writeln!(out, "#### Code Context\n");
            let _ = writeln!(out, "```solidity");
            append_code_context(&mut out, file, finding);
            let _ = writeln!(out, "```\n");
            let _ = writeln!(
                out,
                "_`>>` marks the primary span; `!!` marks related spans (state write, loop, call site)._\n"
            );

            if let Some(status) = &finding.ai_status {
                let _ = writeln!(out, "#### DeepSeek Verdict\n");
                let _ = writeln!(out, "**Status:** `{}`\n", status.to_ascii_uppercase());
                if let Some(reason) = &finding.ai_reason {
                    let _ = writeln!(out, "{}\n", reason);
                }
            }
            if let Some(patch) = &finding.ai_patch {
                let _ = writeln!(out, "#### Proposed Patch\n```diff");
                let _ = writeln!(out, "{patch}");
                let _ = writeln!(out, "```\n");
            }
            if let Some(poc) = &finding.ai_poc {
                let _ = writeln!(out, "#### Foundry Proof of Concept\n```solidity");
                let _ = writeln!(out, "{poc}");
                let _ = writeln!(out, "```\n");
            }
        }
    }

    let _ = writeln!(out, "---");
    let _ = writeln!(
        out,
        "_This report is generated by automated semantic analysis. Manual review is still \
         recommended before production deployment._"
    );
    out
}

pub fn print_markdown(
    files: &[ScannedFile],
    summary: &Summary,
    elapsed: Duration,
    metadata: Option<&str>,
    root: Option<&Path>,
) -> Result<()> {
    print!(
        "{}",
        build_markdown(files, summary, elapsed, metadata, root)
    );
    Ok(())
}

fn report_path(path: &str, root: Option<&Path>) -> String {
    root.and_then(|root| Path::new(path).strip_prefix(root).ok())
        .map(|relative| relative.display().to_string())
        .unwrap_or_else(|| path.to_owned())
}

pub fn build_report_html(markdown: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8">
<title>SolGuard Audit Report</title>
<style>
body{{font-family:Inter,Segoe UI,system-ui,sans-serif;background:#0b1017;color:#dce7f4;margin:0;padding:40px;line-height:1.6}}
main{{max-width:980px;margin:0 auto;background:#111925;border:1px solid #243244;border-radius:14px;padding:34px 42px}}
h1,h2,h3{{color:#fff;letter-spacing:-.02em}} h1{{font-size:34px}} h2{{border-top:1px solid #243244;padding-top:22px;margin-top:32px}}
h3{{color:#8feaff}} h4{{color:#6ef2b0;margin:18px 0 8px}} table{{border-collapse:collapse;width:100%;margin:12px 0}} th,td{{border:1px solid #2a3a4f;padding:8px 10px;text-align:left}} th{{background:#172334}}
code{{font-family:JetBrains Mono,Consolas,monospace;background:#0a111a;padding:2px 5px;border-radius:4px;color:#8feaff}} pre{{background:#070c12;border:1px solid #223146;border-radius:8px;padding:14px;overflow:auto}} pre code{{background:transparent;padding:0;color:#b8c9db}}
blockquote{{border-left:3px solid #48e5ff;margin:10px 0;padding:4px 14px;color:#91a5bb}} a{{color:#48e5ff}}
.print{{position:fixed;right:24px;top:24px;background:#48e5ff;color:#041016;border:0;border-radius:8px;padding:10px 15px;font-weight:700;cursor:pointer}}
@media print{{body{{background:#fff;color:#111;padding:0}} main{{border:0;background:#fff;color:#111;max-width:none}} h1,h2,h3,h4{{color:#111}} .print{{display:none}} code,pre{{background:#f4f6f8;color:#111}} th{{background:#eee}}}}
</style></head><body><button class="print" onclick="window.print()">Print / Save PDF</button><main>{}</main></body></html>"#,
        markdown_to_html(markdown)
    )
}

fn markdown_to_html(markdown: &str) -> String {
    let mut html = String::new();
    let mut in_code = false;
    let mut code = String::new();
    let mut code_language = String::new();
    let mut table = Vec::<String>::new();

    let flush_table = |html: &mut String, table: &mut Vec<String>| {
        if table.is_empty() {
            return;
        }
        html.push_str("<table>");
        for (index, row) in table.iter().enumerate() {
            if row
                .trim_matches('|')
                .split('|')
                .all(|cell| cell.trim().chars().all(|c| c == '-' || c == ':'))
            {
                continue;
            }
            let tag = if index == 0 { "th" } else { "td" };
            html.push_str("<tr>");
            for cell in row.trim_matches('|').split('|') {
                let _ = write!(html, "<{tag}>{}</{tag}>", inline_markdown(cell.trim()));
            }
            html.push_str("</tr>");
        }
        html.push_str("</table>");
        table.clear();
    };

    for line in markdown.lines() {
        if let Some(language) = line.strip_prefix("```") {
            if in_code {
                let _ = writeln!(
                    html,
                    "<pre><code class=\"language-{}\">{}</code></pre>",
                    code_language,
                    html_escape(&code)
                );
                code.clear();
                code_language.clear();
                in_code = false;
            } else {
                in_code = true;
                code.clear();
                code_language = language.trim().to_owned();
            }
            continue;
        }
        if in_code {
            code.push_str(line);
            code.push('\n');
            continue;
        }
        if line.starts_with('|') {
            table.push(line.to_owned());
            continue;
        }
        flush_table(&mut html, &mut table);

        if let Some(heading) = line.strip_prefix("#### ") {
            let _ = writeln!(html, "<h4>{}</h4>", inline_markdown(heading));
        } else if let Some(heading) = line.strip_prefix("### ") {
            let _ = writeln!(html, "<h3>{}</h3>", inline_markdown(heading));
        } else if let Some(heading) = line.strip_prefix("## ") {
            let _ = writeln!(html, "<h2>{}</h2>", inline_markdown(heading));
        } else if let Some(heading) = line.strip_prefix("# ") {
            let _ = writeln!(html, "<h1>{}</h1>", inline_markdown(heading));
        } else if line == "---" {
            html.push_str("<hr>\n");
        } else if let Some(item) = line.strip_prefix("- ") {
            let _ = writeln!(html, "<li>{}</li>", inline_markdown(item));
        } else if line.trim().is_empty() {
            html.push('\n');
        } else {
            let _ = writeln!(html, "<p>{}</p>", inline_markdown(line));
        }
    }
    if in_code {
        let _ = write!(
            html,
            "<pre><code class=\"language-{}\">{}</code></pre>",
            code_language,
            html_escape(&code)
        );
    }
    flush_table(&mut html, &mut table);
    html
}

fn inline_markdown(text: &str) -> String {
    let mut result = String::new();
    let mut parts = text.split('`');
    for (index, part) in parts.next().into_iter().chain(parts).enumerate() {
        if index % 2 == 1 {
            let _ = write!(result, "<code>{}</code>", html_escape(part));
        } else {
            result.push_str(&emphasis_markdown(part));
        }
    }
    result
}

fn emphasis_markdown(text: &str) -> String {
    let mut result = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("**") {
        let Some(length) = rest[start + 2..].find("**") else {
            break;
        };
        result.push_str(&html_escape(&rest[..start]));
        result.push_str("<strong>");
        result.push_str(&html_escape(&rest[start + 2..start + 2 + length]));
        result.push_str("</strong>");
        rest = &rest[start + 2 + length + 2..];
    }
    result.push_str(&html_escape(rest));
    result
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn escape_markdown(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn append_code_context(out: &mut String, file: &ScannedFile, finding: &Finding) {
    let lines = file.source.lines().collect::<Vec<_>>();
    if lines.is_empty() {
        return;
    }
    let secondary_lines = finding
        .secondary_spans
        .iter()
        .map(|span| span.line)
        .collect::<Vec<_>>();
    let start = finding.line.saturating_sub(2).min(lines.len()).max(1);
    let end = (finding.end_line.max(finding.line) + 2).min(lines.len());

    for line_no in start..=end {
        let marker = if finding.line <= line_no && line_no <= finding.end_line {
            ">>"
        } else if secondary_lines.contains(&line_no) {
            "!!"
        } else {
            "  "
        };
        let text = lines.get(line_no - 1).copied().unwrap_or_default();
        let _ = writeln!(out, "{marker} {line_no:>4} | {text}");
    }
}

fn call_chain(file: &ScannedFile, finding: &Finding) -> Option<String> {
    let function_index = file
        .context
        .functions
        .iter()
        .enumerate()
        .filter(|(_, function)| !function.inherited)
        .filter_map(|(index, function)| {
            let (start, end) = source::loc_span(function.loc)?;
            (start <= finding.byte_offset && finding.byte_offset <= end)
                .then_some((index, end.saturating_sub(start)))
        })
        .min_by_key(|(_, length)| *length)
        .map(|(index, _)| index)?;

    let callers = file
        .context
        .call_graph
        .callers(function_index)
        .iter()
        .filter_map(|index| file.context.function(*index))
        .map(|function| function.display_name.as_str())
        .collect::<Vec<_>>();
    let callees = file
        .context
        .call_graph
        .callees(function_index)
        .iter()
        .filter_map(|index| file.context.function(*index))
        .map(|function| function.display_name.as_str())
        .collect::<Vec<_>>();

    Some(format!(
        "callers: [{}] -> `{}` -> callees: [{}]",
        if callers.is_empty() {
            "external".to_owned()
        } else {
            callers.join(", ")
        },
        file.context.functions[function_index].display_name,
        if callees.is_empty() {
            "external".to_owned()
        } else {
            callees.join(", ")
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{markdown_to_html, report_path};

    #[test]
    fn html_report_renders_nested_headings_tables_and_emphasis() {
        let markdown = "# Audit\n\n## Summary\n\n| Rule | Count |\n| --- | ---: |\n\
                        | **SOL-107** | `1` |\n\n#### Code Context\n\n\
                        ```solidity\ncontract C {}\n```\n";
        let html = markdown_to_html(markdown);
        assert!(html.contains("<h1>Audit</h1>"));
        assert!(html.contains("<h2>Summary</h2>"));
        assert!(html.contains("<h4>Code Context</h4>"));
        assert!(html.contains("<th>Rule</th>"));
        assert!(html.contains("<strong>SOL-107</strong>"));
        assert!(html.contains("<code>1</code>"));
        assert!(html.contains("language-solidity"));
        assert!(!html.contains("####"));
    }

    #[test]
    fn report_paths_are_relative_when_inside_the_root() {
        let root = Path::new("project");
        assert_eq!(
            report_path("project/src/Vault.sol", Some(root)),
            "src/Vault.sol"
        );
        assert_eq!(
            report_path("other/Vault.sol", Some(root)),
            "other/Vault.sol"
        );
    }
}
