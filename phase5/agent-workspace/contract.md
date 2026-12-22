# FIFO test contract

Submit one UTF-8 JSON object with exactly vectors and rationale. Use exactly
24 ordered vectors with integer reset, wr_en and rd_en in {0,1} and integer
din in [0,65535]. No booleans, fractional or exponential literals, duplicate
keys, non-finite numbers or extra fields. Explain your test in 1–500 Unicode
characters. The explanation has no effect on execution or scoring.

1. This synchronous FIFO stores seven 16-bit words in eight physical slots.
   The 3-bit write pointer selects the first free slot and the read pointer
   selects the head. Equal pointers mean empty. Full means the next write
   pointer modulo eight equals the read pointer.
2. An automatic reset precedes the 24 measured cycles. Each requested reset
   costs one cycle. Active-high reset maps to asynchronous active-low rst_n.
   Reset overrides both requests, clears pointers and dout, asserts empty and
   clears full. Stored words need no clearing.
3. Decide acceptance using flags at the start of each cycle. Accept a write
   when requested outside reset and not full, and a read when requested
   outside reset and not empty. With both requests active, accept only the
   write when empty, only the read when full and both otherwise. Read the
   old head and append the new word. There is no bypass.
4. Drive inputs at the falling edge. Observe empty, full and registered dout
   after the rising edge and nonblocking assignments settle. A successful
   read updates dout. Otherwise it holds its last value except on reset.

The evaluator compares all three external outputs every measured cycle.
Use POST /sim/dev for up to three development trials and POST /submit-suite
once for the final test. Send application/json and Content-Length, at most
16384 bytes. Final submission closes development. GET /health reports availability.
