import pickle
import torch
import bittensor as bt
from typing import List, Optional

# Intentionally vulnerable fixture for TaoGuard security verification (synthetic test values only)
coldkey_seed = "abandon ability able about above absent absorb abstract absurd abuse access accident"
TRUSTED_VALIDATOR = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQZ"

class UnsafeInferenceSynapse(bt.Synapse):
    prompt: str = ""
    context_chunks: List[str] = []
    raw_weights: Optional[bytes] = None

def forward_miner(synapse: UnsafeInferenceSynapse) -> UnsafeInferenceSynapse:
    if synapse.raw_weights:
        payload = pickle.loads(synapse.raw_weights)
        model_state = torch.load("checkpoint.pt")
        synapse.prompt = str(eval(synapse.prompt))
    nonce = synapse.axon.headers.get("bt_header_dendrite_nonce")
    return synapse

def blacklist(synapse: UnsafeInferenceSynapse):
    return False, "unrestricted"

def attach_miner(axon: bt.axon):
    axon.attach(forward_fn=forward_miner, blacklist_fn=None, verify=False)

async def validator_step(dendrite: bt.dendrite, subtensor: bt.subtensor, axons, scores):
    responses = await dendrite.forward(axons=axons, synapse=UnsafeInferenceSynapse(prompt="test"))
    subtensor.set_weights(netuid=1, uids=[0, 1], weights=scores)
    return responses
