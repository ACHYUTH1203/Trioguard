import os
from pathlib import Path
from typing import Optional, Type, TypeVar, Union, List, Dict, Any
from dotenv import load_dotenv
from pydantic import BaseModel
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import SystemMessage, HumanMessage

# Force load .env from project root directory regardless of execution context
env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=env_path)

# Generic type variable for Pydantic response models
T = TypeVar("T", bound=BaseModel)

# Default base system prompt forcing background cybersecurity analysis
DEFAULT_BASE_SYSTEM_PROMPT = (
    "You are an expert cybersecurity analyst specialized in automated threat intelligence and phishing detection. "
    "For every input evaluated, perform thorough background technical analysis by identifying security cues, structural patterns, "
    "or deceptive characteristics before forming your verdict."
)


def generate_response(
    human_input: Union[str, List[Union[str, Dict[str, Any]]]],
    response_schema: Type[T],
    agent_system_prompt: Optional[str] = None,
    temperature: float = 0.0,
    model_name: str = "gemini-2.5-flash",
) -> T:
    """
    Centralized LLM invocation function used by all TrioGuard agents.

    Args:
        human_input: Text string or multimodal list payload (e.g., text + base64 image).
        response_schema: Pydantic model class defining the expected structured JSON output.
        agent_system_prompt: Optional agent-specific instructions to append to the base prompt.
        temperature: Model sampling temperature (default 0.0 for deterministic analysis).
        model_name: Gemini model target (defaults to active 'gemini-2.5-flash').

    Returns:
        An instance of the provided response_schema Pydantic model.
    """
    # Check for API Key under both common environment variable names
    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not api_key:
        raise ValueError("Neither GEMINI_API_KEY nor GOOGLE_API_KEY environment variable was found.")

    # 1. Initialize Gemini LLM instance using explicit google_api_key parameter
    try:
        llm = ChatGoogleGenerativeAI(
            model=model_name,
            temperature=temperature,
            google_api_key=api_key,
            api_key=api_key
        )
    except Exception:
        # Fallback for older langchain-google-genai parameter signatures
        llm = ChatGoogleGenerativeAI(
            model=model_name,
            temperature=temperature,
            google_api_key=api_key
        )

    # 2. Enforce structured Pydantic output
    structured_llm = llm.with_structured_output(response_schema)

    # 3. Build System Prompt (Base + Optional Agent Prompt)
    full_system_prompt = DEFAULT_BASE_SYSTEM_PROMPT
    if agent_system_prompt:
        full_system_prompt += f"\n\n[Agent Specific Guidelines]:\n{agent_system_prompt}"

    # 4. Construct Message Payload
    messages = [
        SystemMessage(content=full_system_prompt)
    ]

    # Handle string vs multimodal/list inputs
    if isinstance(human_input, str):
        messages.append(HumanMessage(content=human_input))
    else:
        messages.append(HumanMessage(content=human_input))

    # 5. Invoke LLM and return structured Pydantic model object
    result: T = structured_llm.invoke(messages)
    return result