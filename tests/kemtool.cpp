// Test helper: ML-KEM operations for the OpenSSL interop script.
#include "pqc_mpc/mlkem.h"
#include <cstdio>
#include <fstream>
#include <iterator>
using namespace pqc_mpc;
static Bytes rd(const char* p){ std::ifstream f(p, std::ios::binary); return Bytes(std::istreambuf_iterator<char>(f), {}); }
static void wr(const char* p, const Bytes& b){ std::ofstream f(p, std::ios::binary); f.write((const char*)b.data(), b.size()); }
int main(int argc, char** argv){
  auto L = mlkem::Level(std::atoi(argv[1])); std::string mode = argv[2];
  Bytes seed = from_hex(argv[3]); auto kp = mlkem::keygen_internal(L, seed.data(), seed.data()+32);
  if (mode=="keygen") { wr(argv[4], kp.ek); return 0; }
  if (mode=="decap") { Bytes ct = rd(argv[4]); printf("%s\n", to_hex(mlkem::decaps(L, kp.dk, ct)).c_str()); return 0; }
  if (mode=="encap") { Bytes ct; Bytes k = mlkem::encaps(L, kp.ek, ct); wr(argv[4], ct); printf("%s\n", to_hex(k).c_str()); return 0; }
  
}
