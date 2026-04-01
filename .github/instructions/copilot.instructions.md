---
description: Guidelines for developing the AI-Powered HTTP Request Analyzer (WAF) using LangGraph, Gemini 2.5 Flash, and Hybrid RAG.
applyTo: '**/*.py'
# applyTo: 'Describe when these instructions should be loaded by the agent based on task context' # when provided, instructions will automatically be added to the request context when the pattern matches an attached file
---

<!-- Tip: Use /create-instructions in chat to generate content with agent assistance -->

# Project Overview
This project is an advanced HTTP Request Analysis & Web Application Firewall (WAF) system built with LangGraph. 
It uses a Multi-layered Filtering architecture (Defense-in-Depth) to analyze incoming HTTP requests in near real-time, utilizing static rules, caching, Hybrid-Search RAG, and LLM analysis.

# Tech Stack & Constraints
- **Framework**: LangGraph (for state machine and orchestrator), LangChain.
- **LLM Provider**: Google GenAI. Model MUST be exactly `gemini-2.5-flash`.
- **Vector DB**: Qdrant or Milvus (Must support Hybrid Search: Vector Dense + BM25 Sparse).
- **Cache**: Redis.
- **Environment**: All credentials (GOOGLE_API_KEY, REDIS_URL, QDRANT_URL) MUST be loaded from `.env` using `python-dotenv`.
- **Typing**: Use strict Python type hints (Pydantic for state and schemas).

# Core Architecture & Module Structure
The project must follow a highly modular, scalable structure. Do not put everything in one file.

project_root/
├── .env                  # Environment variables
├── orchestrator.py       # LangGraph StateGraph definition and workflow compiler
├── schema/
│   └── state.py          # Pydantic models for GraphState, HttpRequest, and LLM outputs
├── nodes/
│   ├── preprocess.py     # Recursive decoding & Attack Surface Extraction
│   ├── cache_node.py     # Value-based checksum generation and Redis lookup/update
│   ├── rule_engine.py    # Static regex/signature matching
│   ├── rag_node.py       # Hybrid search against CSIC/SecLists payloads
│   └── llm_analyzer.py   # Gemini 2.5 Flash invocation with prompt injection defense
├── utils/
│   └── security.py       # Hashing, text normalization, prompt delimiters
└── config/
    └── settings.py       # Environment variable loading

# LangGraph Workflow (The Orchestrator)
The orchestrator must define the following nodes and conditional edges:
1. `Preprocess_Node`: Normalizes request, performs recursive decoding, extracts payload inputs.
2. `Cache_Lookup_Node`: Hashes extracted *values* only. Checks Redis. 
   - *Condition*: If HIT -> End. If MISS -> `Rule_Engine_Node`.
3. `Rule_Engine_Node`: Quick regex scan on payloads.
   - *Condition*: If MATCH -> `Update_Cache_Node`. If UNKNOWN -> `RAG_Node`.
4. `RAG_Node`: Performs Hybrid Search to fetch top-k similar malicious contexts.
5. `LLM_Node`: Calls Gemini 2.5 Flash with raw inputs + RAG context enclosed in strict XML tags.
6. `Update_Cache_Node`: Saves the final verdict to Redis. -> End.