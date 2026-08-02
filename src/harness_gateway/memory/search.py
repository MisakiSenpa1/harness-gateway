"""Pure bounded lexical normalization shared by memory writes and search."""

from __future__ import annotations

from harness_gateway.core.contracts import (
    MAX_MEMORY_SEARCH_TOKEN_BYTES,
    MAX_MEMORY_SEARCH_TOKENS,
    MemorySizeLimitError,
    MemoryValidationCode,
    canonicalize_memory_content,
    normalize_memory_query,
    normalize_memory_tags,
    tokenize_memory_cjk,
    tokenize_memory_general,
)


def _token_text(tokens: tuple[str, ...]) -> str:
    return " ".join(tokens)


def derive_memory_search_tokens(
    title: str,
    body: str,
    tags: tuple[str, ...] | list[str],
) -> tuple[str, str, str, str]:
    """Return title/body/tag general fields and one ordered CJK token field."""

    canonical_tags = normalize_memory_tags(tags)
    canonicalize_memory_content(title, body, canonical_tags)

    title_tokens = tokenize_memory_general(title)
    body_tokens = tokenize_memory_general(body)
    tag_tokens = tokenize_memory_general(*canonical_tags)
    cjk_tokens = tokenize_memory_cjk(title, body, *canonical_tags)
    token_groups = (title_tokens, body_tokens, tag_tokens, cjk_tokens)
    token_count = sum(len(group) for group in token_groups)
    title_text, body_text, tag_text, cjk_text = tuple(
        _token_text(group) for group in token_groups
    )
    token_texts = (title_text, body_text, tag_text, cjk_text)
    token_bytes = sum(len(value.encode("utf-8")) for value in token_texts)

    if token_count > MAX_MEMORY_SEARCH_TOKENS:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            token_count,
            MAX_MEMORY_SEARCH_TOKENS,
        )
    if token_bytes > MAX_MEMORY_SEARCH_TOKEN_BYTES:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            token_bytes,
            MAX_MEMORY_SEARCH_TOKEN_BYTES,
        )
    return token_texts


def _quote_fts_literal(token: str) -> str:
    """Quote one generated token as an FTS5 string literal."""

    return '"' + token.replace('"', '""') + '"'


def _build_memory_match_expression(query: str) -> str:
    """Return a generated quoted-AND MATCH expression for one public query.

    Caller text is normalized and tokenized before expression construction;
    no caller substring is interpreted as FTS syntax.
    """

    normalized = normalize_memory_query(query)
    general_tokens = tokenize_memory_general(normalized)
    cjk_tokens = tokenize_memory_cjk(normalized)
    clauses = [
        "{title_tokens body_tokens tag_tokens}:"
        + _quote_fts_literal(token)
        for token in general_tokens
    ]
    clauses.extend(
        "cjk_tokens:" + _quote_fts_literal(token) for token in cjk_tokens
    )
    return " AND ".join(clauses)


__all__ = [
    "derive_memory_search_tokens",
    "normalize_memory_query",
    "normalize_memory_tags",
    "tokenize_memory_cjk",
    "tokenize_memory_general",
]
