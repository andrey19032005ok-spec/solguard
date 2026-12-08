//! Shared L2 context detection for oracle and timing rules.

use crate::sema::AnalysisContext;

pub fn is_l2_context(context: &AnalysisContext) -> bool {
    let path = context
        .path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    if path.contains("arbitrum")
        || path.contains("optimism")
        || path.contains("op-stack")
        || path.contains("opstack")
        || path.contains("/l2/")
    {
        return true;
    }
    let source = context.source.to_ascii_lowercase();
    source.contains("arbitrum")
        || source.contains("optimism")
        || source.contains("sequenceruptimefeed")
        || source.contains("sequencer_uptime_feed")
        || source.contains("opstack")
        || source.contains("crossdomain")
        || source.contains("applyl1tol2alias")
        || source.contains("l1tol2")
        || source.contains("l2 sequencer")
        || source.contains("layer 2")
}
