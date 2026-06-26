from __future__ import annotations

from fastapi import APIRouter

from nova_auth.application.agent_tool_gateway_service import AgentToolGatewayService
from nova_auth.domain.models import AgentToolCallRequest, AgentToolCallResult, ToolDefinition


def build_agent_tools_router(gateway: AgentToolGatewayService) -> APIRouter:
    router = APIRouter(prefix="/agent-tools", tags=["agent-tools"])

    @router.get("", response_model=list[ToolDefinition])
    def list_agent_tools() -> list[ToolDefinition]:
        return gateway.list_tools()

    @router.post("/call", response_model=AgentToolCallResult)
    def call_agent_tool(payload: AgentToolCallRequest) -> AgentToolCallResult:
        return gateway.call_tool(payload)

    return router
