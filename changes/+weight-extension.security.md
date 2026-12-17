The optional weight distribution scanner now rejects extension references before reading primitive PyTorch matrices, including extensions already cached in the Python process. These inputs produce incomplete weight analysis.

For misaligned PyTorch metadata frames, weight analysis checks the linear stream for visible anomalies and reports incomplete coverage.
