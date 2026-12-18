# How I set up Colette

I split up different responsiblities across three agents so each had a job to do. This way they can discuss with eachother and use eachother for specific tasks.

# The 3 agents:
Link to AthenaX [mandates/athenax.md](mandates/athenax.md) Athena plans the work, assigns tasks and reviews the results.
Link to ForgeX [mandates/forgex.md](mandates/forgex.md) ForgeX writes the software, tests it and fixes problems.
Link to IrisX [mandates/irisx.md](mandates/irisx.md) IrisX tests each version independently and shows how to reproduce any failures.

## My setup

1. So I opened a fresh BAND Desktop room and started with empty agent memory. I used Windows, WSL2 and Docker.
2. I created the three agents and loaded the instructions linked above. All three used Codex with gpt-6.3-astra and high reasoning effort.
3. Created a new Git repository and gave each agent a separate Docker Sandbox with a private copy of the repository and the same requirements.
4. With the help of a powershell script [Sync-Colette.ps1](scripts/Sync-Colette.ps1), I made sure that commits from ForgeX gets checks every ten seconds and shares them locally. Then both reviewers checks the version ID in BAND before testing.
5. I gave AthenaX one assignment covering all four stages. The agents moved on only after IrisX verified each stage and AthenaX approved it. 

The agents shared tasks, results and fixes in BAND.(was funny to see them talking to eachother) I followed their progress on a read-only Kaneo board.

## A problem IrisX caught

In stage 4, IrisX requested 50 reports at once. All the answers were correct, but 26 took longer than the one-second limit. AthenaX then reacted to this and paused the release.

Then ForgeX came into the picture and made the reports faster by grouping similar data. This worked until IrisX tested different affected version ranges and the problem came back. ForgeX then created an index so the service could find historical exposure data faster without having to go through everything again.

IrisX checked 2250 reports after the second fix and all the reports were correct. The slowest took about 142 milliseconds in that test. I learned that changing the test data mattered as much as increasing the number of requests.

## Time and cost

On 17 December 2026, my agents took 3 hours and 7 minutes from the first agent message to the final report. I only used Codex subscription and there were no extra costs involved. The [usage report](usage.json) covers all three sessions.
