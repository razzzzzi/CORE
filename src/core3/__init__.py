"""CORE3 -- the local routing and memory layer.

Discover cheap and early, execute expensive and late: the registry is the
memory, and the memory is the compounding asset.

This package re-exports the public surface of every module (errors, address,
canonical helpers, models, store, registry, retrieval, predictor, metrics,
clusters, workflow, preconstruct, bootstrap and the CLI entry point) so
callers can ``import core3`` and use ``core3.Registry`` / ``core3.Entry`` /
... directly, while the submodules remain importable as ``core3.<module>``.
All imports are standard-library only; nothing here touches the network.
"""

from __future__ import annotations

__version__ = "1.0.0"

from . import (
    address,
    bootstrap,
    canonical,
    cli,
    clusters,
    errors,
    metrics,
    models,
    predictor,
    preconstruct,
    registry,
    retrieval,
    store,
    workflow,
    workpackage,
)
from .address import (
    DOMAINS,
    Address,
    address_sort_key,
    domain_name,
    normalize_tags,
    parse_address,
)
from .bootstrap import (
    DEFAULT_SEED_PATH,
    INDEX_JSON_NAME,
    INDEX_MD_NAME,
    bootstrap,
    generate_index,
    load_seed,
    render_index_md,
    write_index,
)
from .canonical import (
    canonical_bytes,
    canonical_json,
    format_iso,
    hash_file,
    hash_obj,
    is_expired,
    parse_iso,
    sha256_hex,
    utc_now,
)
from .cli import build_parser, main
from .clusters import ClusterModel, learned_sections, recluster, similar_addresses
from .errors import (
    ConflictError,
    Core3Error,
    IntegrityError,
    NotFoundError,
    SignatureError,
    ValidationError,
)
from .metrics import d_score, full_cover, jit_retrievals_per_block, measure
from .models import (
    GATE_KINDS,
    VERIFY_STATUSES,
    Acceptance,
    Confidence,
    Entry,
    KnowledgeRef,
    ToolRef,
    VerifiedBy,
    WorkflowStep,
)
from .predictor import NeedPredictor, Prediction
from .preconstruct import (
    BUDGET_DEFAULTS,
    P0_HASH,
    PreConstruct,
    build_preconstruct,
    render_agents_md,
    write_preconstruct,
)
from .registry import (
    KEY_FILE,
    Registry,
    generate_key,
    load_key,
    sign_entry,
    sign_payload,
    verify_signature,
)
from .retrieval import NeedQuery, Scored, TfidfIndex, build_vectors, entry_document, tokenize
from .store import RegistryStore
from .workflow import (
    describe_workflow,
    induce_workflow,
    workflow_signature,
    workflow_similarity,
)
from .workpackage import (
    build_from_work_package,
    load_package,
    summarize_for_dispatch,
    validate_package,
)

__all__ = [
    "__version__",
    # submodules
    "address",
    "bootstrap",
    "canonical",
    "cli",
    "clusters",
    "errors",
    "metrics",
    "models",
    "predictor",
    "preconstruct",
    "registry",
    "retrieval",
    "store",
    "workflow",
    "workpackage",
    # address
    "DOMAINS",
    "Address",
    "address_sort_key",
    "domain_name",
    "normalize_tags",
    "parse_address",
    # canonical
    "canonical_bytes",
    "canonical_json",
    "format_iso",
    "hash_file",
    "hash_obj",
    "is_expired",
    "parse_iso",
    "sha256_hex",
    "utc_now",
    # errors
    "ConflictError",
    "Core3Error",
    "IntegrityError",
    "NotFoundError",
    "SignatureError",
    "ValidationError",
    # models
    "GATE_KINDS",
    "VERIFY_STATUSES",
    "Acceptance",
    "Confidence",
    "Entry",
    "KnowledgeRef",
    "ToolRef",
    "VerifiedBy",
    "WorkflowStep",
    # store / registry
    "RegistryStore",
    "Registry",
    "KEY_FILE",
    "generate_key",
    "load_key",
    "sign_entry",
    "sign_payload",
    "verify_signature",
    # retrieval
    "NeedQuery",
    "Scored",
    "TfidfIndex",
    "build_vectors",
    "entry_document",
    "tokenize",
    # predictor / metrics / clusters
    "NeedPredictor",
    "Prediction",
    "d_score",
    "full_cover",
    "measure",
    "jit_retrievals_per_block",
    "ClusterModel",
    "recluster",
    "similar_addresses",
    "learned_sections",
    # workflow / preconstruct
    "induce_workflow",
    "workflow_signature",
    "workflow_similarity",
    "describe_workflow",
    "PreConstruct",
    "build_preconstruct",
    "render_agents_md",
    "write_preconstruct",
    "BUDGET_DEFAULTS",
    "P0_HASH",
    # bootstrap / cli
    "load_seed",
    "bootstrap",
    "generate_index",
    "render_index_md",
    "write_index",
    "DEFAULT_SEED_PATH",
    "INDEX_JSON_NAME",
    "INDEX_MD_NAME",
    "main",
    "build_parser",
    # workpackage
    "build_from_work_package",
    "load_package",
    "summarize_for_dispatch",
    "validate_package",
]
