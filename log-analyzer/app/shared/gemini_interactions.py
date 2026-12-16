"""LangChain adapter for the Google Gemini Interactions API (/v1beta/interactions)."""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Callable, Sequence
from typing import Any

from google import genai
from google.genai._interactions import BadRequestError as InteractionsBadRequestError
from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable, RunnableLambda
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import BaseModel, ConfigDict, Field, SecretStr

GEMINI_INTERACTIONS_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/interactions"
DEFAULT_GEMINI_MODEL = "gemini-4-hydrogen"


def _dereference_json_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Inline JSON Schema $defs/$ref references for Interactions API compatibility."""
    root = copy.deepcopy(schema)
    defs = dict(root.pop("$defs", None) or root.pop("definitions", None) or {})
    root.pop("$schema", None)

    def _resolve(node: Any, seen: frozenset[str] = frozenset()) -> Any:
        if isinstance(node, list):
            return [_resolve(item, seen) for item in node]
        if not isinstance(node, dict):
            return node
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/"):
            def_name = ref.rsplit("/", 1)[-1]
            if def_name in defs and def_name not in seen:
                target = _resolve(copy.deepcopy(defs[def_name]), seen | {def_name})
                merged = {k: v for k, v in node.items() if k != "$ref"}
                if merged:
                    target.update({k: _resolve(v, seen) for k, v in merged.items()})
                return target
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in {"$schema", "$defs", "definitions"}:
                continue
            out[key] = _resolve(value, seen)
        return out

    return _resolve(root)


def _content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                if "text" in item:
                    parts.append(str(item["text"]))
                else:
                    parts.append(json.dumps(item))
            else:
                parts.append(str(item))
        return "\n".join(part for part in parts if part)
    if content is None:
        return ""
    return str(content)


def _step_to_dict(step: Any) -> dict[str, Any]:
    if isinstance(step, dict):
        return dict(step)
    if hasattr(step, "model_dump"):
        return step.model_dump(mode="json", exclude_none=True, by_alias=True)
    result: dict[str, Any] = {}
    for key in ("type", "id", "name", "arguments", "content", "signature", "summary", "text", "error"):
        val = getattr(step, key, None)
        if val is not None:
            result[key] = val
    return result


def _tool_to_interaction_function(tool_obj: Any) -> dict[str, Any]:
    if isinstance(tool_obj, dict) and tool_obj.get("type") == "function" and "name" in tool_obj:
        payload = copy.deepcopy(tool_obj)
        if isinstance(payload.get("parameters"), dict):
            payload["parameters"] = _dereference_json_schema(payload["parameters"])
        return payload

    openai_tool = convert_to_openai_tool(tool_obj)
    fn = openai_tool.get("function", openai_tool)
    params = fn.get("parameters") or {"type": "object", "properties": {}}
    return {
        "type": "function",
        "name": str(fn["name"]),
        "description": str(fn.get("description") or fn["name"]),
        "parameters": _dereference_json_schema(params),
    }


def _messages_to_interaction_input(
    messages: Sequence[BaseMessage],
) -> tuple[str | None, list[dict[str, Any]]]:
    system_parts: list[str] = []
    tool_call_names: dict[str, str] = {}
    steps: list[dict[str, Any]] = []

    for msg in messages:
        if isinstance(msg, SystemMessage):
            text = _content_to_text(msg.content).strip()
            if text:
                system_parts.append(text)
            continue

        if isinstance(msg, HumanMessage):
            steps.append(
                {
                    "type": "user_input",
                    "content": [{"type": "text", "text": _content_to_text(msg.content)}],
                }
            )
            continue

        if isinstance(msg, AIMessage):
            for tc in getattr(msg, "tool_calls", None) or []:
                tc_id = str(tc.get("id") or "")
                tc_name = str(tc.get("name") or "")
                if tc_id and tc_name:
                    tool_call_names[tc_id] = tc_name

            preserved = (msg.additional_kwargs or {}).get("gemini_interaction_steps")
            if isinstance(preserved, list) and preserved:
                for step in preserved:
                    if isinstance(step, dict):
                        steps.append(copy.deepcopy(step))
                continue

            text = _content_to_text(msg.content)
            if text:
                steps.append(
                    {
                        "type": "model_output",
                        "content": [{"type": "text", "text": text}],
                    }
                )
            for tc in getattr(msg, "tool_calls", None) or []:
                call_id = str(tc.get("id") or f"call-{uuid.uuid4().hex[:8]}")
                args = tc.get("args")
                steps.append(
                    {
                        "type": "function_call",
                        "id": call_id,
                        "name": str(tc.get("name") or "unknown"),
                        "arguments": dict(args) if isinstance(args, dict) else {},
                    }
                )
            continue

        if isinstance(msg, ToolMessage):
            call_id = str(msg.tool_call_id or f"call-{uuid.uuid4().hex[:8]}")
            tool_name = str(msg.name or tool_call_names.get(call_id) or "tool")
            text = _content_to_text(msg.content)
            step: dict[str, Any] = {
                "type": "function_result",
                "call_id": call_id,
                "name": tool_name,
                "result": [{"type": "text", "text": text}],
            }
            if getattr(msg, "status", None) == "error":
                step["is_error"] = True
            steps.append(step)
            continue

        steps.append(
            {
                "type": "user_input",
                "content": [{"type": "text", "text": _content_to_text(getattr(msg, "content", msg))}],
            }
        )

    system_instruction = "\n\n".join(system_parts) if system_parts else None
    return system_instruction, steps


def _parse_schema_output(raw_text: str, schema: type[BaseModel] | dict[str, Any]) -> Any:
    cleaned = str(raw_text or "").strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()

    if isinstance(schema, type) and issubclass(schema, BaseModel):
        try:
            return schema.model_validate_json(cleaned)
        except Exception:
            start_idx = cleaned.find("{")
            if start_idx >= 0:
                decoder = json.JSONDecoder()
                parsed, _ = decoder.raw_decode(cleaned[start_idx:])
                return schema.model_validate(parsed)
            raise
    return json.loads(cleaned)


class GeminiInteractionsChatModel(BaseChatModel):
    """LangChain chat model backed by the stateless Gemini Interactions API (`store=false`)."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    model_name: str = Field(default=DEFAULT_GEMINI_MODEL)
    api_key: SecretStr = Field(..., repr=False)
    temperature: float = 0.0
    max_output_tokens: int = 2200
    timeout_seconds: float = 30.0
    thinking_level: str | None = None
    base_url: str | None = None
    automatic_continuation: bool = False
    tools_payload: list[dict[str, Any]] | None = None
    response_format_payload: dict[str, Any] | None = None
    client_factory: Callable[..., Any] | None = Field(default=None, exclude=True, repr=False)

    @property
    def _llm_type(self) -> str:
        return "gemini_interactions"

    @property
    def _identifying_params(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "temperature": self.temperature,
            "max_output_tokens": self.max_output_tokens,
            "thinking_level": self.thinking_level,
        }

    def _build_client(self) -> Any:
        secret = (
            self.api_key.get_secret_value()
            if isinstance(self.api_key, SecretStr)
            else str(self.api_key or "")
        ).strip()
        if not secret:
            raise ValueError("Google Gemini API key is not configured.")
        if self.client_factory is not None:
            return self.client_factory(api_key=secret, base_url=self.base_url)
        http_options: dict[str, Any] = {}
        if self.base_url:
            http_options["base_url"] = self.base_url
        return genai.Client(api_key=secret, http_options=http_options or None)

    def _effective_thinking_level(self) -> str | None:
        if self.thinking_level:
            return self.thinking_level
        lowered = self.model_name.strip().lower()
        if "gemini-4" in lowered or "gemini-3" in lowered:
            return "low"
        return None

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        system_instruction, steps = _messages_to_interaction_input(messages)
        if not steps:
            steps = [{"type": "user_input", "content": [{"type": "text", "text": ""}]}]

        gen_config: dict[str, Any] = {
            "temperature": self.temperature,
            "max_output_tokens": self.max_output_tokens,
        }
        if stop:
            gen_config["stop_sequences"] = list(stop)
        thinking_level = self._effective_thinking_level()
        if thinking_level:
            gen_config["thinking_level"] = thinking_level

        request_body: dict[str, Any] = {
            "model": self.model_name,
            "input": steps,
            "store": False,
            "automatic_continuation": self.automatic_continuation,
            "timeout": float(kwargs.get("timeout") or self.timeout_seconds),
            "generation_config": gen_config,
        }
        if system_instruction:
            request_body["system_instruction"] = system_instruction
        if self.tools_payload:
            request_body["tools"] = self.tools_payload
        if self.response_format_payload:
            request_body["response_format"] = self.response_format_payload

        client = self._build_client()
        try:
            interaction = client.interactions.create(**request_body)
        except InteractionsBadRequestError as exc:
            # Some Gemini preview/non-reasoning variants reject thinking_level; retry cleanly without it.
            if "thinking_level" in gen_config and "thinking_level" in str(exc).lower():
                fallback_config = {k: v for k, v in gen_config.items() if k != "thinking_level"}
                request_body["generation_config"] = fallback_config
                interaction = client.interactions.create(**request_body)
            else:
                raise

        return self._interaction_to_chat_result(interaction)

    def _interaction_to_chat_result(self, interaction: Any) -> ChatResult:
        status = str(getattr(interaction, "status", "") or "").lower()
        errors = getattr(interaction, "errors", None) or []
        if status == "failed":
            err_parts = [
                str(getattr(err, "message", None) or (err.get("message") if isinstance(err, dict) else err))
                for err in errors
            ]
            detail = "; ".join(p for p in err_parts if p) or "Gemini interaction failed"
            raise RuntimeError(detail)

        raw_steps = list(
            getattr(interaction, "steps", None)
            or getattr(interaction, "outputs", None)
            or []
        )
        preserved_steps: list[dict[str, Any]] = []
        text_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []

        for step in raw_steps:
            step_dict = _step_to_dict(step)
            if not step_dict:
                continue
            preserved_steps.append(step_dict)
            step_type = step_dict.get("type")
            if step_type == "model_output":
                for block in step_dict.get("content") or []:
                    if isinstance(block, dict) and block.get("type") == "text":
                        text_val = str(block.get("text") or "")
                        if text_val:
                            text_parts.append(text_val)
            elif step_type == "text":
                text_val = str(step_dict.get("text") or "")
                if text_val:
                    text_parts.append(text_val)
            elif step_type == "function_call":
                call_id = str(step_dict.get("id") or f"call-{uuid.uuid4().hex[:8]}")
                name = str(step_dict.get("name") or "")
                args = step_dict.get("arguments")
                tool_calls.append(
                    {
                        "id": call_id,
                        "name": name,
                        "args": dict(args) if isinstance(args, dict) else {},
                        "type": "tool_call",
                    }
                )

        if not text_parts and not tool_calls:
            output_text = getattr(interaction, "output_text", None)
            if isinstance(output_text, str) and output_text:
                text_parts.append(output_text)

        usage_obj = getattr(interaction, "usage", None)
        usage_dict = (
            usage_obj
            if isinstance(usage_obj, dict)
            else (usage_obj.model_dump(mode="json", exclude_none=True) if hasattr(usage_obj, "model_dump") else {})
        )
        in_tok = int(usage_dict.get("total_input_tokens") or usage_dict.get("input_tokens") or 0)
        out_tok = int(usage_dict.get("total_output_tokens") or usage_dict.get("output_tokens") or 0)
        thought_tok = int(usage_dict.get("total_thought_tokens") or 0)
        cached_tok = int(usage_dict.get("total_cached_tokens") or 0)
        total_tok = int(usage_dict.get("total_tokens") or (in_tok + out_tok))

        usage_metadata: dict[str, Any] = {
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "total_tokens": total_tok,
            "input_token_details": {"cache_read": cached_tok},
            "output_token_details": {"reasoning": thought_tok},
        }
        response_metadata = {
            "provider": "gemini",
            "model_name": getattr(interaction, "model", None) or self.model_name,
            "interaction_id": getattr(interaction, "id", None),
            "interaction_status": status or "completed",
            "token_usage": usage_dict,
        }
        additional_kwargs: dict[str, Any] = {}
        if preserved_steps:
            additional_kwargs["gemini_interaction_steps"] = preserved_steps

        ai_msg = AIMessage(
            content="\n".join(text_parts),
            tool_calls=tool_calls,
            additional_kwargs=additional_kwargs,
            usage_metadata=usage_metadata,
            response_metadata=response_metadata,
        )
        return ChatResult(generations=[ChatGeneration(message=ai_msg)])

    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | Callable[..., Any] | Any],
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> GeminiInteractionsChatModel:
        _ = tool_choice, kwargs
        converted = [_tool_to_interaction_function(tool_obj) for tool_obj in tools]
        return self.model_copy(update={"tools_payload": converted})

    def with_structured_output(
        self,
        schema: dict[str, Any] | type[BaseModel],
        *,
        include_raw: bool = False,
        **kwargs: Any,
    ) -> Runnable[Any, Any]:
        _ = kwargs
        if isinstance(schema, type) and issubclass(schema, BaseModel):
            raw_schema = schema.model_json_schema()
        elif isinstance(schema, dict):
            raw_schema = schema
        else:
            raise TypeError(f"Unsupported structured output schema type: {type(schema)!r}")

        response_format_payload = {
            "type": "text",
            "mime_type": "application/json",
            "schema": _dereference_json_schema(raw_schema),
        }
        structured_model = self.model_copy(
            update={
                "response_format_payload": response_format_payload,
                "tools_payload": None,
            }
        )

        def _invoke(messages: Any, config: Any = None) -> Any:
            raw_msg = structured_model.invoke(messages, config=config)
            raw_text = _content_to_text(getattr(raw_msg, "content", raw_msg))
            parsed = None
            parsing_error: Exception | None = None
            try:
                parsed = _parse_schema_output(raw_text, schema)
            except Exception as exc:  # noqa: BLE001
                parsing_error = exc
            if include_raw:
                return {"raw": raw_msg, "parsed": parsed, "parsing_error": parsing_error}
            if parsing_error is not None:
                raise parsing_error
            return parsed

        return RunnableLambda(_invoke)
