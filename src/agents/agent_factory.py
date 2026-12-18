"""Build and run one LangChain agent call."""
from langchain.agents import create_agent
from typing import List
from .middlewares import AnyMiddleware
from src.llm_clients import resolve_llm_api
from src.tools import resolve_tools, ToolName


async def invoke_agent(
    messages: List,
    model : str = "",
    endpoint:str = "",
    system_prompt: str = "",
    tools: List[ToolName] = [],
    middleware: List[AnyMiddleware] = [],
    **kwargs):
    """Create an agent on the given (or default) model with the prompt, tools and middleware, and run it on `messages`."""
    additional = {}
    if system_prompt != "":
        additional['system_prompt'] = system_prompt
    if tools:
        additional['tools'] = resolve_tools(tools)
    if middleware:
        additional['middleware'] = middleware


    agent = create_agent(model=resolve_llm_api(model,endpoint),
                        **kwargs,
                        **additional)
    
    return await agent.ainvoke({"messages": messages})
