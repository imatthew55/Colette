# How I set up Colette

I split up different responsiblities across three agents so each had a job to do.

| Agent | Job |
| --- | --- |
| [AthenaX](mandates/athenax.md) | Plans the work, assigns tasks and reviews the results. |
| [ForgeX](mandates/forgex.md) | Writes the software, tests it and fixes problems. |
| [IrisX](mandates/irisx.md) | Tests each version independently and shows how to reproduce any failures. |

## My setup

1. I opened a fresh BAND Desktop room and started with empty agent memory. I used Windows, WSL2 and Docker.
2. I created the three agents and loaded the instructions linked above. All three used Codex with **gpt-6.3-astra** and high reasoning effort.
3. I created a new Git repository and gave each agent a separate Docker Sandbox with a private copy of the repository and the same requirements.
4. I configured it in a way so that it checks for new commits from ForgeX every ten seconds and shares them locally. Both reviewers checks the version ID in BAND before testing.
5. I gave AthenaX one assignment covering all four stages. The agents moved on only after IrisX verified each stage and AthenaX approved it. 

The agents shared tasks, results and fixes in BAND.(was funny to see them talking to eachother) I followed their progress on a read-only Kaneo board.

## A problem IrisX caught

In Stage 4, IrisX requested 50 reports at once. All the answers were correct, but **26 took longer than the one-second limit**. AthenaX paused the release.

ForgeX made the reports faster by grouping similar data. With a wider mix of software versions, the delay returned. ForgeX then changed how the service looked up past risks.

IrisX checked 2,250 reports after the second fix. All were correct. The slowest took **about 142 milliseconds** in that test.

I learned that changing the test data mattered as much as increasing the number of requests.

## Time and cost

On 17 December 2026, my agents took **3 hours and 7 minutes** from the first agent message to the final report. I only used Codex subscription and there were no extra costs involved. The [usage report](usage.json) covers all three sessions.
