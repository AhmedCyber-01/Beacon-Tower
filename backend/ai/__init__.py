"""Module 4: an optional, provider-agnostic LLM layer.

Collected text is untrusted. It is wrapped in random delimiters, the model is told it is
data, and whatever comes back is parsed, validated against a schema and cleaned before it is
stored. Nothing the model says triggers an action.
"""
