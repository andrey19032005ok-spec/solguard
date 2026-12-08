//! Shared proxy/upgradeable evidence used by SOL-126 and SOL-139.

use crate::sema::{AnalysisContext, ContractInfo};

pub fn is_upgradeable_context(context: &AnalysisContext, contract: &ContractInfo) -> bool {
    if contract_name_or_bases(contract) {
        return true;
    }
    let Some((start, end)) = crate::source::loc_span(contract.loc) else {
        return false;
    };
    let text = context
        .source
        .get(start..end)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if text.contains("erc1967")
        || text.contains("erc-1967")
        || text.contains("erc7201")
        || text.contains("_implementation_slot")
        || text.contains("_admin_slot")
        || text.contains("proxiableuuid")
        || text.contains("_authorizeupgrade")
    {
        return true;
    }
    contract.functions.iter().any(|index| {
        context.function(*index).is_some_and(|function| {
            function.name == "_authorizeUpgrade"
                || function.name == "proxiableUUID"
                || function
                    .external_calls
                    .iter()
                    .any(|call| call.is_delegatecall())
                || function.modifiers.iter().any(|modifier| {
                    let lower = modifier.to_ascii_lowercase();
                    lower.contains("initializer") || lower.contains("reinitializer")
                })
        })
    })
}

fn contract_name_or_bases(contract: &ContractInfo) -> bool {
    let name = contract.name.to_ascii_lowercase();
    if name.contains("proxy") || name.contains("upgradeable") || name.contains("uups") {
        return true;
    }
    contract.bases.iter().any(|base| {
        let base = base.to_ascii_lowercase();
        base.contains("initializable")
            || base.contains("uups")
            || base.contains("erc1967")
            || base.contains("upgradeable")
            || base.contains("transparentproxy")
            || base == "proxy"
    })
}
