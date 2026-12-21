Weight analysis now checks PyTorch archive roots in linear time, retaining storage evidence only for competing `data.pkl` paths. Ambiguous roots still produce an incomplete analysis.
