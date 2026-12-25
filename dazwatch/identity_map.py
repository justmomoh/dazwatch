"""Who may do what: the one place that maps tools to scopes and tool servers to audiences.

Keycloak is set up from this map, the tool servers enforce it, and the agent asks for exactly it.
"""
# scope each tool needs
TOOL_SCOPES = {
    "list_open_tickets": "tickets:read",
    "get_ticket": "tickets:read",
    "post_reply": "tickets:write",
    "search_docs": "docs:read",
    "get_doc": "docs:read",
    "get_customer": "customers:read",
    "find_customer": "customers:read",
    "send_email": "email:send",
}

# scopes that belong to each tool server; a token for one server is useless at the others
SERVER_SCOPES = {
    "tickets": ["tickets:read", "tickets:write"],
    "docs": ["docs:read"],
    "customers": ["customers:read"],
    "email": ["email:send"],
}


def audience(server):
    """The `aud` value a token must carry to be accepted by this tool server."""
    return f"dazwatch-{server}"
