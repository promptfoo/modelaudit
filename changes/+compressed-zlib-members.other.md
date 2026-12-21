Scanning concatenated zlib streams now advances to the next member when a bounded read returns both compressed input tails. Previously the scan could stall before inspecting later members.
