"""AI-assisted filling of the single marked block in a fork-PoC template.

The model is never allowed to rewrite the fork setup, flash-loan plumbing,
imports or final impact assertions. It receives those as immutable context and
must return only the statements for ``__CENTURION_AI_TODO__``.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

MARKER = "// __CENTURION_AI_TODO__"
PROVIDER_DEFAULTS = {
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "key_env": "DEEPSEEK_API_KEY",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-3.1-flash-lite-preview",
        "key_env": "GEMINI_API_KEY",
    },
    "ollama": {
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "llama3.1",
        "key_env": "",
    },
    # Zero-API mode: Centurion writes a file handoff for the OpenCode/Gemini
    # agent; it never performs an HTTP request for this provider.
    "agent": {
        "base_url": "",
        "model": "agent",
        "key_env": "",
    },
}


@dataclass
class AIConfig:
    provider: str = "auto"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    timeout: int = 180
    temperature: float = 0.1
    max_tokens: int = 5000
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_env(cls, provider: str = "auto", model: str = "") -> "AIConfig":
        from vuln_forge.core.ollama import detect, openai_base_url, preferred_model

        provider = (provider or "auto").lower()
        detected: dict[str, Any] | None = None
        if provider in {"auto", ""}:
            env_provider = os.environ.get("SOLGUARD_AI_PROVIDER", "").strip().lower()
            if env_provider:
                provider = env_provider
            elif os.environ.get("DEEPSEEK_API_KEY"):
                provider = "deepseek"
            elif os.environ.get("GEMINI_API_KEY"):
                provider = "gemini"
            else:
                # Zero-API default. Never probe Ollama implicitly; a local
                # Ollama server is only used when explicitly requested.
                provider = "agent"
        if provider == "agent":
            return cls(provider="agent", model=(model.strip() or "agent"))
        defaults = PROVIDER_DEFAULTS.get(provider, {})
        base_url = (
            os.environ.get("SOLGUARD_AI_BASE_URL", "")
            or defaults.get("base_url", "")
        )
        requested_model = model.strip()
        if requested_model.lower() in {"auto", "default"}:
            requested_model = ""
        resolved_model = requested_model or os.environ.get("SOLGUARD_AI_MODEL", "")
        if resolved_model.lower() in {"auto", "default"}:
            resolved_model = ""
        extra: dict[str, Any] = {}
        if provider == "ollama":
            if detected is None:
                detected = detect(timeout=1.0)
            base_url = (
                os.environ.get("SOLGUARD_AI_BASE_URL", "")
                or os.environ.get("SOLGUARD_OLLAMA_BASE_URL", "")
                or os.environ.get("OLLAMA_HOST", "")
                or detected.get("openai_base_url", "")
                or openai_base_url()
                or defaults.get("base_url", "")
            )
            resolved_model = (
                resolved_model
                or os.environ.get("SOLGUARD_OLLAMA_MODEL", "")
                or preferred_model(detected.get("models", []), model)
                or defaults.get("model", "")
            )
            extra["ollama"] = detected
        return cls(
            provider=provider,
            model=resolved_model,
            base_url=base_url,
            api_key=os.environ.get("SOLGUARD_AI_API_KEY", "")
            or (os.environ.get(defaults.get("key_env", ""), "") if defaults.get("key_env") else ""),
            extra=extra,
        )

    @property
    def is_agent(self) -> bool:
        return self.provider == "agent"

    @property
    def enabled(self) -> bool:
        if self.provider == "agent":
            return False
        if self.provider == "ollama":
            return bool(self.base_url and self.model)
        return bool(self.api_key and self.base_url and self.model)


class AIFiller:
    def __init__(self, config: AIConfig | None = None, transport: Callable[[str], str] | None = None):
        self.config = config or AIConfig.from_env()
        self.transport = transport

    def _chat(self, prompt: str) -> str:
        if self.transport:
            return self.transport(prompt)
        if self.config.is_agent:
            raise RuntimeError(
                "agent provider is file-handoff only; use verify-poc instead of an HTTP call"
            )
        if not self.config.enabled:
            raise RuntimeError(
                f"AI provider '{self.config.provider}' is not configured "
                f"(set {PROVIDER_DEFAULTS.get(self.config.provider, {}).get('key_env', 'API key')})"
            )
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        payload = {
            "model": self.config.model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a senior Solidity exploit engineer. Return ONLY the "
                        "statements that replace one marker inside a Foundry PoC. "
                        "Do not add imports, contracts, functions, markdown or prose."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"AI HTTP {error.code}: {detail}") from error
        except Exception as error:
            raise RuntimeError(f"AI request failed: {error}") from error
        try:
            return str(body["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as error:
            raise RuntimeError(f"unexpected AI response: {body}") from error

    def chat(self, prompt: str) -> str:
        """Send a raw prompt through the configured provider."""
        return self._chat(prompt)

    def build_prompt(self, template: str, context: dict[str, Any]) -> str:
        card = context.get("card") or context.get("kb_card") or {}
        function = context.get("function_source") or context.get("function") or context.get("source") or ""
        signature = context.get("function_signature") or context.get("signature") or ""
        tokens = context.get("token_addresses") or context.get("tokens") or []
        target_var = context.get("target_variable", "target")
        attacker_var = context.get("attacker_variable", "ATTACKER")
        profit_var = context.get("profit_variable", "profit")
        stolen_var = context.get("stolen_shares_var", "stolenShares")
        harvested = context.get("mode") == "harvested"
        target_state = (
            f"The inherited fixture already deployed the target as `{target_var}`."
            if harvested
            else "TARGET is a placeholder address with no code."
        )
        first_line = (
            ""
            if harvested
            else f"- First statement must be exactly: {context.get('fixture_deploy_line', '')}"
        )
        if context.get("compact"):
            contract_source = context.get("contract_source") or function
            return f"""Fill exactly one Foundry test block for a local fixture.

PROTOCOL: {context.get("protocol", "unknown")}
EXECUTION CONTEXT:
{context.get("deployment_note", "")}

FIXTURE CONTRACT: {context.get("fixture_contract", "")}
FIXTURE SOURCE:
```solidity
{contract_source}
```

TEST STATE:
- {attacker_var} is already pranked and has 1 ether.
- {target_state}
- `{stolen_var}` and `{profit_var}` are declared internal variables.
- Allowed cheatcodes: vm.deal, vm.prank, vm.startPrank, vm.stopPrank.

Return ONLY Solidity statements for:
{MARKER}

Rules:
{first_line}
- Never call `TARGET.<member>`.
- Use `{target_var}` for every target call.
- Do NOT call vm.startPrank or vm.stopPrank; {attacker_var} is already the active pranked caller.
- `withdraw` returns no value: call `instance.withdraw(1 ether);` and then set `{stolen_var} = 1;`.
- Do not redeclare `{stolen_var}` or `{profit_var}`.
- Set `{stolen_var}` to a non-zero value.
- Do not set `{profit_var}`; the shell computes it automatically.
- No imports, pragma, contract/function wrappers, markdown, comments or TODO.
"""
        return f"""Target: {context.get("protocol", "unknown protocol")} on {context.get("target_chain", "unknown chain")}

EXECUTION CONTEXT:
{context.get("deployment_note", "TARGET is a deployed contract on the selected chain.")}

FIXTURE CONTRACT (empty for a live fork target):
{context.get("fixture_contract", "")}

MANDATORY FIRST LINE FOR LOCAL FIXTURE:
{context.get("fixture_deploy_line", "")}

TARGET VARIABLE IN SCOPE: {target_var}
ATTACKER VARIABLE IN SCOPE: {attacker_var}

TARGET FUNCTION SIGNATURE:
{signature}

TARGET FUNCTION SOURCE (from solguard_inspect_function):
```solidity
{function}
```

TOKEN / PROTOCOL ADDRESSES:
{json.dumps(tokens, indent=2, ensure_ascii=False)}

RELEVANT CENTURION KB CARD:
{json.dumps(card, indent=2, ensure_ascii=False)}

IMMUTABLE FOUNDRY PoC SHELL (do not modify anything outside the marker):
```solidity
{template}
```

Replace ONLY:
{MARKER}

Requirements:
- Return Solidity statements only, no markdown fences, no imports, no contract/function wrapper.
- If FIXTURE CONTRACT is non-empty, TARGET is a placeholder with no code: the first statement must be the MANDATORY FIRST LINE above and all calls must use that local variable. Never call `TARGET.<member>`.
- If EXECUTION CONTEXT says TARGET is a placeholder, deploy the fixture with `new <Contract>()` and use that local variable; never call members on the placeholder address.
- If EXECUTION CONTEXT says the fixture already deployed the target, use `{target_var}` directly and do not redeploy it.
- Use `{target_var}` for the target, `{attacker_var}` for the attacker, and existing token/flash-loan helpers where present.
- The statements must set `{profit_var}` (ETH delta) and `{stolen_var}` when applicable.
- Do not add `TODO`, placeholders or explanatory prose.
- Keep the final `assertGt` checks meaningful: exploit must produce measurable attacker profit or permanent revert.
"""

    def _finish(self, template: str, prompt: str, raw: str) -> dict[str, Any]:
        raw = raw.strip()
        fenced = re.search(r"```(?:solidity)?\s*(.*?)```", raw, flags=re.DOTALL | re.IGNORECASE)
        body = (fenced.group(1) if fenced else raw).strip()
        if MARKER in body or "TODO" in body:
            raise RuntimeError("AI returned a placeholder/TODO")
        if any(token in body for token in ("pragma solidity", "import ", "contract CenturionAttack")):
            raise RuntimeError("AI attempted to modify the immutable shell")
        if not body:
            raise RuntimeError("AI returned an empty block")
        indented = "\n".join("        " + line if line.strip() else "" for line in body.splitlines())
        filled = template.replace(MARKER, indented)
        return {
            "provider": self.config.provider,
            "model": self.config.model,
            "body": indented,
            "source": filled,
            "prompt": prompt,
            "raw": raw,
        }

    def fill(self, template: str, context: dict[str, Any]) -> dict[str, Any]:
        if MARKER not in template:
            raise RuntimeError(f"template does not contain {MARKER}")
        prompt = self.build_prompt(template, context)
        return self._finish(template, prompt, self._chat(prompt))

    def repair(
        self,
        template: str,
        context: dict[str, Any],
        previous_body: str,
        error: str,
    ) -> dict[str, Any]:
        """Ask for a corrected block after a compiler or runtime failure."""
        if MARKER not in template:
            raise RuntimeError(f"template does not contain {MARKER}")
        prompt = (
            self.build_prompt(template, context)
            + "\n\nPREVIOUS ATTEMPT (failed):\n```solidity\n"
            + previous_body.strip()
            + "\n```\n\nCOMPILER/RUNTIME ERROR:\n```text\n"
            + error[-5000:].strip()
            + "\n```\n\nReturn a corrected full replacement for the marker only. "
            "Fix every undeclared identifier and keep the immutable shell unchanged."
        )
        return self._finish(template, prompt, self._chat(prompt))
