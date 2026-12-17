# Colette

**Team Collete - Dark Factory Hackathon - Exposure track**

I entered the hackathon solo as Team Collete. I built Colette in BAND to coordinate three AI agents. They built **Exposure**, a service that helps IT teams decide what to patch first.

Imagine you have ten security updates waiting but only time to install one today. Which one should you pick? Exposure compares the risks and recommends where to start. The issue stays open on the dashboard until a new scan confirms the fix.

I used a separate Kaneo board to see what each agent was working on and which tasks were ready for review.

## Try Exposure

To Start, take a look at [Stage 4 setup guide](stage-4/RUN.md). It explains how to run the service with Docker and open the dashboard.

## What the agents built

| the Stage | What it added | Published tests passed |
| --- | --- | ---: |
| [1](stage-1/RUN.md) | Software tracking and daily patch plans | 8/8 |
| [2](stage-2/RUN.md) | A dashboard and support for four package ecosystems | 20/20 |
| [3](stage-3/RUN.md) | Checks for related packages and a view of past risks | 26/26 |
| [4](stage-4/RUN.md) | Updated security alerts, late scans, accepted risks and failed upgrades | 32/32 |

Each stage includes the previous tests.

## Behind the scenes

I first tried combining Claude and Codex with an open-weight model running on my PC through Ollama. I wanted each agent to work in its own Docker sandbox, but I had trouble getting Claude to start inside one on Windows. With Codex I had no issues, so I used it for all three agents in the final run.

[How I set up the agents](FACTORY.md) · [BAND conversation](room.json) · [Model usage](usage.json)
