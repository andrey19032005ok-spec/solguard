"""Stable import surface for the six-class invariant generator."""

from vuln_forge.generators.foundry_suite_gen import (
    InvariantSuiteBuilder,
    PROFILE,
    PROFILE_NAME,
    generate_invariant_suite,
    update_foundry_toml,
)

__all__ = [
    "InvariantSuiteBuilder",
    "PROFILE",
    "PROFILE_NAME",
    "generate_invariant_suite",
    "update_foundry_toml",
]
