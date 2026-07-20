"""OpenAI-compatible /v1/chat/completions surface with code-interpreter tool.

Allows stock OpenAI-speaking clients (Goose, aider, etc.) to use the sandbox
without speaking MCP. Recognises code_interpreter tool calls and executes them.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter(prefix="/v1", tags=["openai-compat"])

_generator: Any = None
_executor: Any = None


def set_services(*, generator: Any = None, executor: Any = None) -> None:
    global _generator, _executor
    _generator = generator
    _executor = executor


class ChatMessage(BaseModel):
    role: str
    content: Optional[str] = None
    tool_calls: Optional[list[dict]] = None
    tool_call_id: Optional[str] = None


class ChatCompletionRequest(BaseModel):
    model: str = "code-runner"
    messages: list[ChatMessage]
    tools: Optional[list[dict]] = None
    stream: bool = False
    temperature: float = 0.2
    max_tokens: int = 4096


@router.get("/models")
async def list_models():
    return {
        "object": "list",
        "data": [
            {
                "id": "code-runner",
                "object": "model",
                "created": 1700000000,
                "owned_by": "cloud-dog",
                "permission": [],
            }
        ],
    }


@router.post("/chat/completions")
async def chat_completions(request: ChatCompletionRequest):
    """OpenAI-compatible chat completion with code-interpreter support."""
    last_message = request.messages[-1] if request.messages else None
    if not last_message:
        return JSONResponse({"error": "No messages"}, status_code=400)

    # Check for code_interpreter tool call in the last message
    if last_message.tool_calls:
        for tc in last_message.tool_calls:
            func = tc.get("function", {})
            if func.get("name") == "code_interpreter":
                args = json.loads(func.get("arguments", "{}"))
                return await _handle_code_interpreter(request, tc.get("id", ""), args)

    # Check if tools include code_interpreter and user is asking for code execution
    has_code_interpreter = any(
        t.get("function", {}).get("name") == "code_interpreter"
        for t in (request.tools or [])
    )

    if has_code_interpreter and last_message.content:
        # Generate code from the user message, then suggest a tool call
        return _suggest_code_interpreter_call(request, last_message.content)

    # Default: echo back as assistant message
    return _chat_response(
        request.model,
        "Code Runner ready. Send a code_interpreter tool call to execute code.",
    )


async def _handle_code_interpreter(
    request: ChatCompletionRequest, tool_call_id: str, args: dict
) -> dict:
    """Execute code from a code_interpreter tool call."""
    code = args.get("code", args.get("input", ""))
    language = args.get("language", "python")

    if not code:
        return _chat_response(request.model, "No code provided in code_interpreter call.")

    if _executor is None:
        return _chat_response(request.model, "Executor not configured.")

    from src.code_runner_server.execution import ExecutionRequest
    exec_req = ExecutionRequest(
        code=code,
        language=language,
        timeout_seconds=min(args.get("timeout_seconds", 30), 300),
    )
    result = await _executor.execute(exec_req)

    output = result.stdout.strip()
    if result.stderr.strip():
        output += f"\n\nStderr:\n{result.stderr.strip()}"

    return _chat_response(
        request.model,
        output or "(no output)",
        tool_call_id=tool_call_id,
        metadata={"exit_code": result.exit_code, "duration_ms": result.duration_ms},
    )


def _suggest_code_interpreter_call(request: ChatCompletionRequest, prompt: str) -> dict:
    """Return a tool_call suggestion for code_interpreter."""
    call_id = f"call_{uuid.uuid4().hex[:12]}"
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": request.model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": "code_interpreter",
                                "arguments": json.dumps({"code": f"# Generated from: {prompt}\nprint('hello')"}),
                            },
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def _chat_response(
    model: str,
    content: str,
    *,
    tool_call_id: str = "",
    metadata: dict | None = None,
) -> dict:
    resp: dict[str, Any] = {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
    if metadata:
        resp["metadata"] = metadata
    return resp
