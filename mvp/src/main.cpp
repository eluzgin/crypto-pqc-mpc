// pqmpc: MVP of n-of-n threshold ML-DSA signing across networked parties.
//
//   pqmpc node <config>                    run one party
//   pqmpc ctl <host:port> <command...>     talk to a party's control port
//       status | setup | keygen | presign [n] | sign <tx.json> | approve <id> | deny <id>
//   pqmpc verify <pubkey.bin> <tx.json|file.msg> <file.sig>
//   pqmpc canon <tx.json>                  print the canonical bytes that get signed
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <iostream>

#include "node.h"
#include "pqc_mpc/mldsa.h"

using namespace mvp;

namespace {

int usage() {
  std::cerr << "usage:\n"
               "  pqmpc node <config>\n"
               "  pqmpc ctl <host:port> status|setup|keygen|presign [n]|sign <tx.json>|approve <id>|deny <id>\n"
               "  pqmpc verify <pubkey.bin> <tx.json|file.msg> <file.sig>\n"
               "  pqmpc canon <tx.json>\n";
  return 2;
}

Bytes message_bytes(const std::string& path) {
  const Bytes raw = read_file(path);
  size_t i = 0;
  while (i < raw.size() && (raw[i] == ' ' || raw[i] == '\n' || raw[i] == '\r' || raw[i] == '\t')) ++i;
  if (i < raw.size() && raw[i] == '{') return Tx::parse_json(std::string(raw.begin(), raw.end())).canonical();
  return Tx::parse_canonical(raw).canonical();
}

int ctl(const std::string& addr, std::vector<std::string> args) {
  if (args.size() == 2 && args[0] == "sign") args[1] = hex(read_file(args[1]));
  std::string line;
  for (auto& a : args) line += (line.empty() ? "" : " ") + a;
  const Addr a = Addr::parse(addr);
  addrinfo hints{}, *res = nullptr;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(a.host.c_str(), std::to_string(a.port).c_str(), &hints, &res) != 0 || !res) {
    std::cerr << "cannot resolve " << addr << "\n";
    return 1;
  }
  int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
    std::cerr << "cannot connect to " << addr << ": " << std::strerror(errno) << "\n";
    return 1;
  }
  freeaddrinfo(res);
  line += "\n";
  if (write(fd, line.data(), line.size()) != ssize_t(line.size())) return 1;
  std::string buf, last;
  char ch;
  while (read(fd, &ch, 1) == 1) {
    if (ch != '\n') {
      buf += ch;
      continue;
    }
    std::cout << buf << std::endl;
    last = buf;
    buf.clear();
  }
  close(fd);
  return last.rfind("OK", 0) == 0 ? 0 : 1;
}

int verify(const std::string& pk_path, const std::string& msg_path, const std::string& sig_path) {
  const Bytes pk = read_file(pk_path), sig = read_file(sig_path), msg = message_bytes(msg_path);
  pqc_mpc::mldsa::Level L;
  if (pk.size() == 1312) L = pqc_mpc::mldsa::Level::ML_DSA_44;
  else if (pk.size() == 1952) L = pqc_mpc::mldsa::Level::ML_DSA_65;
  else if (pk.size() == 2592) L = pqc_mpc::mldsa::Level::ML_DSA_87;
  else {
    std::cerr << "not an ML-DSA public key\n";
    return 1;
  }
  const bool ok = pqc_mpc::mldsa::verify(L, pk, msg.data(), msg.size(), sig);
  std::cout << (ok ? "valid" : "INVALID") << " ML-DSA-" << int(L) << " signature on " << Tx::parse_canonical(msg).describe()
            << std::endl;
  return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return usage();
  const std::string cmd = argv[1];
  try {
    if (cmd == "node" && argc == 3) {
      Node node(Config::load(argv[2]));
      node.run();
      return 0;
    }
    if (cmd == "ctl" && argc >= 4) return ctl(argv[2], std::vector<std::string>(argv + 3, argv + argc));
    if (cmd == "verify" && argc == 5) return verify(argv[2], argv[3], argv[4]);
    if (cmd == "canon" && argc == 3) {
      const Bytes m = message_bytes(argv[2]);
      std::cout.write(reinterpret_cast<const char*>(m.data()), std::streamsize(m.size()));
      return 0;
    }
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return usage();
}
