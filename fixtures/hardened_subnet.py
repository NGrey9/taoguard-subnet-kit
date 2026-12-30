import json
import numpy as np
import torch
import bittensor as bt
from typing import List, Optional
from pydantic import Field, field_validator

MIN_VALIDATOR_STAKE = 1000.0
TRUSTED_VALIDATOR = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"

class HardenedInferenceSynapse(bt.Synapse):
    prompt: str = Field(default="", max_length=4096)
    context_chunks: List[str] = Field(default_factory=list, max_length=16)
    completion: Optional[str] = Field(default=None, max_length=8192)

    @field_validator("context_chunks")
    @classmethod
    def validate_chunks(cls, value: List[str]) -> List[str]:
        if any(len(chunk) > 2048 for chunk in value):
            raise ValueError("Context chunk exceeds max byte budget")
        return value

    def deserialize(self) -> Optional[str]:
        return self.completion

class HardenedMiner:
    def __init__(self, metagraph: bt.metagraph):
        self.metagraph = metagraph
        self.last_nonce_by_hotkey = {}

    def verify_monotonic_nonce(self, hotkey: str, headers: dict) -> None:
        nonce = int(headers.get("bt_header_dendrite_nonce", "0"))
        prev_nonce = self.last_nonce_by_hotkey.get(hotkey, 0)
        if nonce <= prev_nonce:
            raise ValueError("Replayed or non-monotonic dendrite nonce")
        self.last_nonce_by_hotkey[hotkey] = nonce

    def forward(self, synapse: HardenedInferenceSynapse) -> HardenedInferenceSynapse:
        state = torch.load("weights.pt", weights_only=True)
        parsed = json.loads(json.dumps({"len": len(synapse.prompt), "keys": len(state)}))
        synapse.completion = f"ok:{parsed['len']}"
        return synapse

    def blacklist(self, synapse: HardenedInferenceSynapse):
        hotkey = synapse.dendrite.hotkey
        if hotkey not in self.metagraph.hotkeys:
            return True, "Unregistered hotkey"
        uid = self.metagraph.hotkeys.index(hotkey)
        if not self.metagraph.validator_permit[uid]:
            return True, "Validator permit required"
        if float(self.metagraph.S[uid]) < MIN_VALIDATOR_STAKE:
            return True, "Insufficient validator stake"
        return False, "Authorized validator"

    def priority(self, synapse: HardenedInferenceSynapse) -> float:
        uid = self.metagraph.hotkeys.index(synapse.dendrite.hotkey)
        return float(self.metagraph.S[uid])

    def attach(self, axon: bt.axon):
        axon.attach(
            forward_fn=self.forward,
            blacklist_fn=self.blacklist,
            priority_fn=self.priority,
        )

async def hardened_validator_step(dendrite: bt.dendrite, subtensor: bt.subtensor, metagraph, axons, raw_scores):
    responses = await dendrite.forward(
        axons=axons,
        synapse=HardenedInferenceSynapse(prompt="benchmark"),
        timeout=12.0,
    )
    scores = np.nan_to_num(np.asarray(raw_scores, dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
    assert np.isfinite(scores).all()
    uids, weights = bt.utils.weight_utils.process_weights_for_netuid(
        uids=metagraph.uids,
        weights=scores,
        netuid=1,
        subtensor=subtensor,
        metagraph=metagraph,
    )
    subtensor.set_weights(netuid=1, uids=uids, weights=weights, wait_for_inclusion=True)
    return responses
