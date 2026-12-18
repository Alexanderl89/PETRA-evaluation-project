"""Call an agent until every item of its reply is valid, asking again only for the items still missing."""
import logging
from typing import Any, Dict, List, Optional, Protocol, Sequence, Type, TypeVar

from langchain.messages import HumanMessage
from pydantic import BaseModel

from src.models.validation import check_partial_reply, vary_repeated_feedback
from src.trace_sink import trace_scope
from .agent_factory import invoke_agent
from .middlewares import CustomMW

runlog = logging.getLogger("RUNLOG")  # the target's log file; warnings also reach the console

# Consecutive retries with no newly-accepted item before we give up on the stage.
STALL_LIMIT = 3

SetT = TypeVar("SetT", bound=BaseModel)


class HasId(Protocol):
    """Any finding, decision or result model: it has a string `id` and dumps to a dict."""
    id: str

    def model_dump(self) -> Dict[str, Any]: ...


async def invoke_until_valid(system_prompt: str, payload: str,
                             scheme: Type[SetT],
                             input_items: Sequence[HasId],
                             model : str = "",endpoint:str = "",
                             host: Optional[str] = None,
                             tools=None, middleware=None,
                             stage: str = "") -> Optional[SetT]:
    """Run the agent and re-ask for the missing or invalid items until all are valid; None after STALL_LIMIT rounds without progress."""
    hoststring = f"Host: {host}, " if host else ""

    base_message = HumanMessage(content=payload)
    messages = [base_message]
    inputs_by_id = {item.id: item for item in input_items}
    accepted: List[HasId] = []
    pending: List[str] = list(inputs_by_id.keys())
    sent: List[str] = []  # the feedback of earlier retries
    # Created once, so a retry reuses the summary of a request that was too large.
    middleware = middleware or [CustomMW.summarization(sys_prompt=system_prompt)]
    retry_attempt = 0
    nonProgression = 0

    while True:

        if retry_attempt > 0:
            runlog.debug(f"{hoststring}running retry attempt: {retry_attempt}, retries without progress: {nonProgression}"
                         f", accepted so far: {len(accepted)}/{len(input_items)}")

        with trace_scope(stage=stage, attempt=retry_attempt):
            response = await invoke_agent(
                messages=messages,
                model=model,
                endpoint=endpoint,
                system_prompt=system_prompt,
                tools=tools or [],
                middleware=middleware)
        valid, feedback = check_partial_reply(scheme, response["messages"][-1].content, pending)
        if valid is None:
            runlog.debug(f"{hoststring}parsing failed:\n{feedback}")
            nonProgression += 1
        else:
            accepted += valid
            accepted_ids = {item.id for item in accepted}
            pending = [i for i in pending if i not in accepted_ids]

            # Return with valid response
            if not pending:
                accepted_by_id = {y.id: y for y in accepted}
                return scheme(items=[accepted_by_id[i] for i in inputs_by_id.keys()])

            nonProgression = 0 if valid else nonProgression + 1
            runlog.debug(f"{hoststring}{scheme.__name__}: validation failed:\n{feedback}")

        retry_attempt += 1
        

        # Give up if the model can't improve for STALL_LIMIT retries in a row.
        if nonProgression >= STALL_LIMIT:
            break
            
        messages = [base_message, HumanMessage(content=vary_repeated_feedback(feedback, sent, retry_attempt))]
        sent.append(feedback)

    runlog.warning(f"{hoststring}no progress for {STALL_LIMIT} retries; "
                               f"stopping with {len(accepted)}/{len(input_items)} accepted.")
    return None
