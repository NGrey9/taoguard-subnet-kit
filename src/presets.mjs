/**
 * Built-in realistic Bittensor subnet presets for Yuma Consensus & Weight-Copying Lab,
 * Synapse Security Auditor Lab, and SS58 / Commit-Reveal demos.
 *
 * All hotkeys are deterministically derived synthetic prefix-42 addresses (zero real keys).
 */

import { deriveSyntheticSs58 } from './crypto-ss58.mjs';

function makeValidators(specs) {
  return specs.map(([uid, name, stake]) => ({
    uid,
    name,
    stake,
    hotkey: deriveSyntheticSs58(`validator-${name}-${uid}`, 42),
  }));
}

function makeMiners(names) {
  return names.map((name, idx) => ({
    uid: 100 + idx,
    name,
    hotkey: deriveSyntheticSs58(`miner-${name}-${100 + idx}`, 42),
  }));
}

const DEFAULT_MINERS = makeMiners([
  'miner-alpha',
  'miner-beta',
  'miner-gamma',
  'miner-delta',
  'miner-epsilon',
]);

export const YUMA_PRESETS = {
  healthy: {
    id: 'healthy',
    name: 'Healthy Balanced Subnet',
    description:
      'Five independent validators with diversified stake evaluate five miners honestly across 3 epochs. Minor organic scoring variance preserves high validator trust and zero copying anomalies.',
    params: { kappa: 0.5, bondsMovingAvg: 0.9, bondsPenalty: 0.0, liquidAlpha: false, emissionTao: 100 },
    epochs: [
      {
        epoch: 101,
        validators: makeValidators([
          [0, 'val-foundation', 24000],
          [1, 'val-tensorops', 21000],
          [2, 'val-quantlab', 19500],
          [3, 'val-neuramesh', 18000],
          [4, 'val-openverify', 17500],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.31, 0.25, 0.20, 0.14, 0.10],
          [0.29, 0.26, 0.19, 0.16, 0.10],
          [0.30, 0.24, 0.21, 0.15, 0.10],
          [0.28, 0.27, 0.20, 0.14, 0.11],
          [0.32, 0.23, 0.20, 0.15, 0.10],
        ],
      },
      {
        epoch: 102,
        validators: makeValidators([
          [0, 'val-foundation', 24000],
          [1, 'val-tensorops', 21000],
          [2, 'val-quantlab', 19500],
          [3, 'val-neuramesh', 18000],
          [4, 'val-openverify', 17500],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.27, 0.29, 0.21, 0.13, 0.10],
          [0.26, 0.30, 0.20, 0.14, 0.10],
          [0.28, 0.28, 0.21, 0.13, 0.10],
          [0.25, 0.31, 0.19, 0.15, 0.10],
          [0.27, 0.28, 0.22, 0.13, 0.10],
        ],
      },
      {
        epoch: 103,
        validators: makeValidators([
          [0, 'val-foundation', 24000],
          [1, 'val-tensorops', 21000],
          [2, 'val-quantlab', 19500],
          [3, 'val-neuramesh', 18000],
          [4, 'val-openverify', 17500],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.24, 0.31, 0.23, 0.12, 0.10],
          [0.25, 0.30, 0.22, 0.14, 0.09],
          [0.23, 0.32, 0.23, 0.13, 0.09],
          [0.26, 0.29, 0.24, 0.12, 0.09],
          [0.24, 0.31, 0.22, 0.13, 0.10],
        ],
      },
    ],
  },

  weight_copying_cartel: {
    id: 'weight_copying_cartel',
    name: 'Weight-Copying Cartel',
    description:
      'Two lazy validators shadow val-leader with a 1-epoch lag without running independent inference benchmarks, while a synchronized cartel pair submits cloned skewed weights.',
    params: { kappa: 0.5, bondsMovingAvg: 0.9, bondsPenalty: 0.1, liquidAlpha: false, emissionTao: 100 },
    epochs: [
      {
        epoch: 201,
        validators: makeValidators([
          [0, 'val-leader', 30000],
          [1, 'val-honest-b', 22000],
          [2, 'val-copier-1', 18000],
          [3, 'val-copier-2', 16000],
          [4, 'val-dust-spam', 300],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.52, 0.22, 0.14, 0.08, 0.04],
          [0.48, 0.25, 0.15, 0.08, 0.04],
          [0.20, 0.20, 0.20, 0.20, 0.20],
          [0.20, 0.20, 0.20, 0.20, 0.20],
          [0.02, 0.02, 0.02, 0.04, 0.90],
        ],
      },
      {
        epoch: 202,
        validators: makeValidators([
          [0, 'val-leader', 30000],
          [1, 'val-honest-b', 22000],
          [2, 'val-copier-1', 18000],
          [3, 'val-copier-2', 16000],
          [4, 'val-dust-spam', 300],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.14, 0.56, 0.18, 0.08, 0.04],
          [0.16, 0.52, 0.19, 0.09, 0.04],
          [0.52, 0.22, 0.14, 0.08, 0.04], // Exact lag-1 copy of val-leader epoch 201!
          [0.52, 0.22, 0.14, 0.08, 0.04], // Exact lag-1 copy + cartel clone with copier-1!
          [0.01, 0.01, 0.02, 0.04, 0.92],
        ],
      },
      {
        epoch: 203,
        validators: makeValidators([
          [0, 'val-leader', 30000],
          [1, 'val-honest-b', 22000],
          [2, 'val-copier-1', 18000],
          [3, 'val-copier-2', 16000],
          [4, 'val-dust-spam', 300],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.10, 0.18, 0.54, 0.12, 0.06],
          [0.12, 0.20, 0.50, 0.12, 0.06],
          [0.14, 0.56, 0.18, 0.08, 0.04], // Exact lag-1 copy of val-leader epoch 202!
          [0.14, 0.56, 0.18, 0.08, 0.04], // Exact lag-1 copy + cartel clone!
          [0.00, 0.02, 0.02, 0.06, 0.90],
        ],
      },
    ],
  },

  single_whale_collusion: {
    id: 'single_whale_collusion',
    name: 'Single-Whale Collusion',
    description:
      'A dominant whale validator holding 54% of subnet stake funnels 88% weight to its allied miner-epsilon, breaching kappa=0.5 consensus clipping and capturing miner emissions.',
    params: { kappa: 0.5, bondsMovingAvg: 0.9, bondsPenalty: 0.2, liquidAlpha: false, emissionTao: 100 },
    epochs: [
      {
        epoch: 301,
        validators: makeValidators([
          [0, 'val-whale-syndicate', 54000],
          [1, 'val-independent-1', 15000],
          [2, 'val-independent-2', 13000],
          [3, 'val-independent-3', 10000],
          [4, 'val-independent-4', 8000],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.03, 0.03, 0.03, 0.03, 0.88],
          [0.34, 0.28, 0.22, 0.14, 0.02],
          [0.32, 0.30, 0.21, 0.15, 0.02],
          [0.35, 0.27, 0.22, 0.14, 0.02],
          [0.33, 0.29, 0.21, 0.15, 0.02],
        ],
      },
      {
        epoch: 302,
        validators: makeValidators([
          [0, 'val-whale-syndicate', 54000],
          [1, 'val-independent-1', 15000],
          [2, 'val-independent-2', 13000],
          [3, 'val-independent-3', 10000],
          [4, 'val-independent-4', 8000],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.02, 0.03, 0.03, 0.03, 0.89],
          [0.33, 0.29, 0.22, 0.14, 0.02],
          [0.31, 0.30, 0.23, 0.14, 0.02],
          [0.34, 0.28, 0.21, 0.15, 0.02],
          [0.32, 0.29, 0.22, 0.15, 0.02],
        ],
      },
    ],
  },

  bond_oscillation_attack: {
    id: 'bond_oscillation_attack',
    name: 'Bond-Oscillation Attack',
    description:
      'Adversarial validator val-oscillator whipsaws 100% weight allocation between opposite miners every epoch to game EMA bond decay and mislead lagging copiers.',
    params: { kappa: 0.5, bondsMovingAvg: 0.85, bondsPenalty: 0.15, liquidAlpha: true, emissionTao: 100 },
    epochs: [
      {
        epoch: 401,
        validators: makeValidators([
          [0, 'val-steady-a', 26000],
          [1, 'val-steady-b', 24000],
          [2, 'val-steady-c', 22000],
          [3, 'val-oscillator', 20000],
          [4, 'val-steady-d', 8000],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.30, 0.26, 0.20, 0.14, 0.10],
          [0.29, 0.27, 0.20, 0.14, 0.10],
          [0.31, 0.25, 0.21, 0.13, 0.10],
          [0.92, 0.02, 0.02, 0.02, 0.02],
          [0.28, 0.26, 0.22, 0.14, 0.10],
        ],
      },
      {
        epoch: 402,
        validators: makeValidators([
          [0, 'val-steady-a', 26000],
          [1, 'val-steady-b', 24000],
          [2, 'val-steady-c', 22000],
          [3, 'val-oscillator', 20000],
          [4, 'val-steady-d', 8000],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.29, 0.27, 0.20, 0.14, 0.10],
          [0.30, 0.26, 0.21, 0.13, 0.10],
          [0.30, 0.26, 0.20, 0.14, 0.10],
          [0.02, 0.02, 0.02, 0.02, 0.92],
          [0.29, 0.27, 0.20, 0.14, 0.10],
        ],
      },
      {
        epoch: 403,
        validators: makeValidators([
          [0, 'val-steady-a', 26000],
          [1, 'val-steady-b', 24000],
          [2, 'val-steady-c', 22000],
          [3, 'val-oscillator', 20000],
          [4, 'val-steady-d', 8000],
        ]),
        miners: DEFAULT_MINERS,
        weights: [
          [0.30, 0.26, 0.20, 0.14, 0.10],
          [0.30, 0.27, 0.19, 0.14, 0.10],
          [0.31, 0.25, 0.20, 0.14, 0.10],
          [0.90, 0.02, 0.02, 0.03, 0.03],
          [0.29, 0.26, 0.21, 0.14, 0.10],
        ],
      },
    ],
  },
};

const VALID_SYNTHETIC_HOTKEY = deriveSyntheticSs58('hardened-subnet-validator-hotkey', 42);
const CORRUPTED_SYNTHETIC_HOTKEY =
  VALID_SYNTHETIC_HOTKEY.slice(0, -1) + (VALID_SYNTHETIC_HOTKEY.endsWith('1') ? '2' : '1');

export const CODE_AUDIT_PRESETS = {
  vulnerable: {
    id: 'vulnerable',
    name: 'Vulnerable Subnet (Miner + Validator)',
    filename: 'vulnerable_subnet.py',
    code: `import pickle
import torch
import bittensor as bt
from typing import List, Optional

# CRITICAL: Embedded coldkey mnemonic and corrupted SS58 literal
coldkey_seed = "abandon ability able about above absent absorb abstract absurd abuse access accident"
TRUSTED_VALIDATOR = "${CORRUPTED_SYNTHETIC_HOTKEY}"

class InferenceSynapse(bt.Synapse):
    prompt: str = ""
    context_chunks: List[str] = []
    raw_weights: Optional[bytes] = None

def forward_miner(synapse: InferenceSynapse) -> InferenceSynapse:
    # CRITICAL: Unsafe pickle & torch.load deserialization
    if synapse.raw_weights:
        payload = pickle.loads(synapse.raw_weights)
        model_state = torch.load("/tmp/checkpoint.pt")
        synapse.prompt = str(eval(synapse.prompt))
    nonce = synapse.axon.headers.get("bt_header_dendrite_nonce")
    return synapse

def blacklist(synapse: InferenceSynapse):
    return False, "allow everything"

def attach_miner(axon: bt.axon):
    # HIGH: Missing priority_fn and signature verification disabled
    axon.attach(forward_fn=forward_miner, blacklist_fn=None, verify=False)

async def validator_step(dendrite: bt.dendrite, subtensor: bt.subtensor, axons, scores):
    # MEDIUM: Missing timeout and unvalidated set_weights
    responses = await dendrite.forward(axons=axons, synapse=InferenceSynapse(prompt="test"))
    subtensor.set_weights(netuid=1, uids=[0, 1], weights=scores)
    return responses
`,
  },

  hardened: {
    id: 'hardened',
    name: 'Hardened Production Subnet (0 Findings)',
    filename: 'hardened_subnet.py',
    code: `import json
import numpy as np
import torch
import bittensor as bt
from typing import List, Optional
from pydantic import Field, field_validator

MIN_VALIDATOR_STAKE = 1000.0
TRUSTED_VALIDATOR = "${VALID_SYNTHETIC_HOTKEY}"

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
`,
  },
};

export const SS58_PRESETS = {
  validBittensor: {
    label: 'Valid Bittensor Hotkey (Prefix 42)',
    address: VALID_SYNTHETIC_HOTKEY,
  },
  substrateAlice: {
    label: 'Substrate Alice Vector (Prefix 42)',
    address: '5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY',
  },
  corruptedChecksum: {
    label: 'Corrupted Checksum Hotkey',
    address: CORRUPTED_SYNTHETIC_HOTKEY,
  },
  polkadotPrefix0: {
    label: 'Wrong Network Prefix (Polkadot 0)',
    address: '15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5',
  },
};
