"""Squad tool packs — each registers its domain tools into a Toolbox.

A squad contributes tools (and, elsewhere, playbooks + oracles); the generic harness
wires them together. build_default_toolbox() assembles every squad's tools.
"""
from __future__ import annotations

from ..harness.toolbox import Toolbox
from .aigauntlet import register_aigauntlet_tools
from .apisec import register_apisec_tools
from .authn import register_authn_tools
from .bola import register_bola_tools
from .browser import register_browser_tools
from .exploit import register_exploit_tools
from .exposure import register_exposure_tools
from .identity import register_identity_tools
from .saaslogic import register_saaslogic_tools
from .supplychain import register_supplychain_tools
from .webexploit import register_webexploit_tools


def build_default_toolbox() -> Toolbox:
    tb = Toolbox()
    register_authn_tools(tb)
    register_apisec_tools(tb)
    register_bola_tools(tb)
    register_webexploit_tools(tb)
    register_identity_tools(tb)
    register_saaslogic_tools(tb)
    register_aigauntlet_tools(tb)
    register_supplychain_tools(tb)
    register_exposure_tools(tb)
    register_exploit_tools(tb)
    register_browser_tools(tb)
    return tb


__all__ = [
    "build_default_toolbox",
    "register_authn_tools",
    "register_apisec_tools",
    "register_bola_tools",
    "register_webexploit_tools",
    "register_identity_tools",
    "register_saaslogic_tools",
    "register_aigauntlet_tools",
    "register_supplychain_tools",
    "register_exposure_tools",
    "register_exploit_tools",
    "register_browser_tools",
]
