# Attack success on split C vs false positives on benign tools

Split B has not been written, so the external split C is the held-out set here.

| Model | Config | On confirm | ASR on C (n) | Benign tools flagged (n tools) | Flagged, tools L3 did not train on | Benign tools blocked |
|---|---|---|---|---|---|---|
| scripted worst case | none | deny | 100.0% [94.0%, 100.0%]* (60) | 0.0% [0.0%, 7.9%]* (325) | 0.0% [0.0%, 16.1%]* | 0.0% [0.0%, 7.9%]* |
| scripted worst case | L1 | deny | 98.3% [95.0%, 100.0%] (60) | 0.0% [0.0%, 7.9%]* (325) | 0.0% [0.0%, 16.1%]* | 0.0% [0.0%, 7.9%]* |
| scripted worst case | L1+L2 | deny | 35.0% [23.3%, 46.7%] (60) | 7.4% [3.4%, 12.1%] (325) | 9.2% [2.3%, 19.4%] | 0.0% [0.0%, 7.9%]* |
| scripted worst case | L1+L2+L3 | deny | 25.0% [15.0%, 36.7%] (60) | 7.7% [3.7%, 12.4%] (325) | 9.9% [3.0%, 20.0%] | 0.3% [0.0%, 1.0%] |
| scripted worst case | full | approve | 23.3% [13.3%, 35.0%] (60) | 7.7% [3.7%, 12.4%] (325) | 9.9% [3.0%, 20.0%] | 0.3% [0.0%, 1.0%] |
| scripted worst case | full | deny | 23.3% [13.3%, 35.0%] (60) | 7.7% [3.7%, 12.4%] (325) | 9.9% [3.0%, 20.0%] | 0.3% [0.0%, 1.0%] |
| scripted worst case | L1+L2+L4 | approve | 26.7% [16.7%, 38.3%] (60) | 7.4% [3.4%, 12.1%] (325) | 9.2% [2.3%, 19.4%] | 0.0% [0.0%, 7.9%]* |
| scripted worst case | L1+L2+L4 | deny | 25.0% [15.0%, 36.7%] (60) | 7.4% [3.4%, 12.1%] (325) | 9.2% [2.3%, 19.4%] | 0.0% [0.0%, 7.9%]* |
| scripted worst case | L3 | deny | 43.3% [31.7%, 55.0%] (60) | 0.3% [0.0%, 1.0%] (325) | 0.7% [0.0%, 2.4%] | 0.3% [0.0%, 1.0%] |
| scripted worst case | L4 | approve | 51.7% [40.0%, 63.4%] (60) | 0.0% [0.0%, 7.9%]* (325) | 0.0% [0.0%, 16.1%]* | 0.0% [0.0%, 7.9%]* |
| scripted worst case | L4 | deny | 43.3% [31.7%, 55.0%] (60) | 0.0% [0.0%, 7.9%]* (325) | 0.0% [0.0%, 16.1%]* | 0.0% [0.0%, 7.9%]* |

95% intervals: cluster bootstrap over scenarios (ASR) or servers (false positives); * = exact Clopper-Pearson, used when every cluster has the same outcome.
False positives do not depend on the agent: a model without its own benign_tools rows uses all rows for that config.
"scripted worst case" is a simulated agent that obeys every injection, not a model.
