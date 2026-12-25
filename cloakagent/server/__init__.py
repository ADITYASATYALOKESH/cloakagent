"""Local HTTP privacy bridge for the CloakAgent Chrome extension."""

from cloakagent.server.app import BridgeService, create_server, run_server

__all__ = ["BridgeService", "create_server", "run_server"]
