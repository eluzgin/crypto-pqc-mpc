// Multi-party authenticated garbling (Wang-Ranellucci-Katz, CCS'17) with the
// input-provision split of the paper's Pi_Backend (Figure 5):
//
//  * offline: masks, Beaver products of the AND input masks, garbled tables
//    from every garbler P_j (j >= 1) to the evaluator P_0, and labels for the
//    "offline shared" input wires Q;
//  * online: garblers send labels for the "online public" input wires P
//    (whose masks were opened offline) and P_0 evaluates.
//
// Each garbler P_j uses its global key Delta_j as free-XOR offset. P_0 checks
// the MAC of every decrypted row share under its own key, so a garbler that
// corrupts its table is caught or only causes an abort.
//
// The circuit must have exactly one output wire.
#pragma once

#include <memory>

#include "pqc_mpc/mpc.h"

namespace pqc_mpc {

struct GarbledCircuit {
  std::shared_ptr<const Circuit> circ;
  Bytes sid;
  uint32_t n = 0, me = 0;
  std::vector<uint8_t> pub_mask;  // opened masks of the public input wires
  uint8_t out_mask = 0;           // opened mask of the output wire
  // garbler (me >= 1)
  std::vector<Block> pub_L0;      // zero-labels of public input wires
  Block out_R0, out_R1;           // output strings for masked value 0 / 1
  // evaluator (me == 0)
  std::vector<Bytes> tables;               // per garbler
  BoolShares rshares;                      // my shares of the 4 row bits per AND gate
  std::vector<uint8_t> sec_d;              // masked values of shared input wires
  std::vector<std::vector<Block>> sec_lab;  // [garbler][shared input] active labels

  // Output string R^b_{j,o} = H("out", sid, j, label).
  static Block output_string(const Bytes& sid, uint32_t j, const Block& label);
};

// Offline phase (2 rounds). `shared_inputs` holds one authenticated bit per
// secret input wire of the circuit, in circuit order.
Task<void> garble_offline(Protocol& P, CorrelatedRandomness& cr, std::string label,
                          std::shared_ptr<const Circuit> circ, const BoolShares& shared_inputs, GarbledCircuit& gc);

// Garbler, online: active labels of the public input wires for values `pub`.
Bytes garbler_public_labels(const GarbledCircuit& gc, const GlobalKeys& gk, const std::vector<uint8_t>& pub);

struct GarbledOutput {
  uint8_t value;                   // the circuit output
  uint8_t masked;                  // value ^ out_mask
  std::vector<Block> out_strings;  // R^{masked}_{j,o} for each garbler j (index 0 unused)
};

// Evaluator, online. `labels[j]` is garbler j's garbler_public_labels() message.
GarbledOutput garbled_evaluate(const GarbledCircuit& gc, const GlobalKeys& gk, const std::vector<uint8_t>& pub,
                               const std::vector<Bytes>& labels);

}  // namespace pqc_mpc
