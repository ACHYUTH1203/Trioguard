import json
from pathlib import Path
from typing import Optional, Type, TypeVar, Union, List, Dict, Any
from pydantic import BaseModel
from langchain_core.messages import SystemMessage, HumanMessage
from langchain_ollama import ChatOllama

# Generic type variable for Pydantic response models
T = TypeVar("T", bound=BaseModel)

# Default base system prompt forcing background cybersecurity analysis
DEFAULT_BASE_SYSTEM_PROMPT = (
    "You are an expert cybersecurity analyst specialized in automated threat intelligence and phishing detection. "
    "For every input evaluated, perform thorough background technical analysis by identifying security cues, structural patterns, "
    "or deceptive characteristics before forming your verdict."
)

CONFIG_PATH = Path(__file__).resolve().parent / "models_config.json"


def get_default_model() -> str:
    """Reads the default local model from models_config.json."""
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "r") as f:
                config = json.load(f)
                return config.get("default_model", "qwen2.5:3b")
        except Exception:
            pass
    return "qwen2.5:3b"


def generate_response(
    human_input: Union[str, List[Union[str, Dict[str, Any]]]],
    response_schema: Type[T],
    agent_system_prompt: Optional[str] = None,
    temperature: float = 0.0,
    model_name: Optional[str] = None,
) -> T:
    """
    Centralized local LLM invocation function using Ollama exclusively.

    Args:
        human_input: Text string or multimodal payload (e.g., text + image).
        response_schema: Pydantic model class defining expected structured JSON output.
        agent_system_prompt: Optional agent-specific instructions.
        temperature: Model sampling temperature (default 0.0).
        model_name: Optional model override (used by evaluation script).

    Returns:
        An instance of the provided response_schema Pydantic model.
    """
    # Use specified model (evaluation mode) or fallback to config default (frontend mode)
    target_model = model_name or get_default_model()

    # Initialize local ChatOllama instance
    llm = ChatOllama(
        model=target_model,
        temperature=temperature,
        format="json"
    )

    # Enforce structured Pydantic output mapping
    structured_llm = llm.with_structured_output(response_schema)

    # Build System Prompt
    full_system_prompt = DEFAULT_BASE_SYSTEM_PROMPT
    if agent_system_prompt:
        full_system_prompt += f"\n\n[Agent Specific Guidelines]:\n{agent_system_prompt}"

    # Construct Message Payload
    messages = [
        SystemMessage(content=full_system_prompt),
        HumanMessage(content=human_input)
    ]

    # Execute local inference and return Pydantic object
    result: T = structured_llm.invoke(messages)
    return result