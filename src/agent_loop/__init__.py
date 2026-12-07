"""AgentLoop control-plane package.

The runtime is organised into independently testable units that follow the
frozen design in ``.agent-local/security/ADR-0001.md``:

* ``agent_loop.intake`` - trusted Issue ingestion, authorization and body
  fingerprints (A02).
* ``agent_loop.state`` - claims, leases and recovery (A03).
* ``agent_loop.providers`` - model provider adapters (A01).
* ``agent_loop.isolation`` / ``agent_loop.broker`` - sandbox policy and
  credential broker (A04).
* ``agent_loop.worker`` - candidate worker adapter (A05).
* ``agent_loop.review`` - independent reviewer and repair loop (A06).
* ``agent_loop.quota`` - quota classification and cooldowns (A07).
* ``agent_loop.publish`` - trusted artifact validation and publishing (A08).
* ``agent_loop.ci`` - trusted CI triggering and evidence (A09).
* ``agent_loop.merge`` - controlled merge decisions (A10).
* ``agent_loop.cli`` - command line entry points (A11).

Modules are added by their owning task. Code in this package must treat all
Issue, diff, model and artifact content as untrusted data; authorization and
policy decisions come only from trusted control-plane configuration.
"""

__all__ = ["__version__"]

__version__ = "0.1.0.dev0"
