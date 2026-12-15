"""CORE3 -- the local routing and memory layer.

Discover cheap and early, execute expensive and late: the registry is the
memory, and the memory is the compounding asset.

This package re-exports the public surface of every module (errors, address,
canonical helpers, models, store, registry, retrieval, predictor, metrics,
clusters, workflow, preconstruct, bootstrap, signatures_ed25519, pathpolicy,
migrate and the CLI entry point) so callers can ``import core3`` and use
``core3.Registry`` / ``core3.Entry`` / ... directly, while the submodules
remain importable as ``core3.<module>``.
All imports are standard-library only; nothing here touches the network.
"""

from __future__ import annotations

__version__ = "1.1.0"

from . import (
    address,
    bootstrap,
    canonical,
    cli,
    clusters,
    errors,
    metrics,
    migrate,
    models,
    pathpolicy,
    predictor,
    preconstruct,
    registry,
    retrieval,
    signatures_ed25519,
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
from .migrate import (
    MIGRATE_REPORT_SCHEMA,
    migrate_all,
    migrate_index,
    migrate_predictor,
    migrate_registry,
    migrate_seed,
)
from .pathpolicy import check_syntactic_ref, ref_parts, resolve_within_root
from .registry import (
    ED25519_METHOD,
    HMAC_METHOD,
    JOURNAL_SCHEMA,
    JOURNAL_TRAIN_SCHEMA,
    KEY_FILE,
    Registry,
    generate_key,
    load_key,
    sign_entry,
    sign_payload,
    verify_signature,
)
from .retrieval import (
    BM25Scorer,
    Corpus,
    IndexCache,
    NeedQuery,
    Scored,
    Scorer,
    TfidfIndex,
    TfidfScorer,
    build_vectors,
    char_ngrams,
    corpus_fingerprint,
    entry_document,
    resolve_scorer,
    tokenize,
)
from .signatures_ed25519 import (
    Ed25519KeyPair,
    generate_keypair,
    key_id_of,
    keypair_from_hex,
    keypair_from_seed,
    public_to_hex,
    seed_to_hex,
    sign,
    verify,
)
from .store import RegistryStore, atomic_write_bytes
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
    "migrate",
    "models",
    "pathpolicy",
    "predictor",
    "preconstruct",
    "registry",
    "retrieval",
    "signatures_ed25519",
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
    "atomic_write_bytes",
    "Registry",
    "KEY_FILE",
    "ED25519_METHOD",
    "HMAC_METHOD",
    "JOURNAL_SCHEMA",
    "JOURNAL_TRAIN_SCHEMA",
    "generate_key",
    "load_key",
    "sign_entry",
    "sign_payload",
    "verify_signature",
    # signatures_ed25519 (Ed25519) / pathpolicy / migrate
    "Ed25519KeyPair",
    "generate_keypair",
    "key_id_of",
    "keypair_from_hex",
    "keypair_from_seed",
    "public_to_hex",
    "seed_to_hex",
    "sign",
    "verify",
    "check_syntactic_ref",
    "ref_parts",
    "resolve_within_root",
    "MIGRATE_REPORT_SCHEMA",
    "migrate_all",
    "migrate_index",
    "migrate_predictor",
    "migrate_registry",
    "migrate_seed",
    # retrieval
    "NeedQuery",
    "Scored",
    "Scorer",
    "TfidfIndex",
    "TfidfScorer",
    "BM25Scorer",
    "Corpus",
    "IndexCache",
    "build_vectors",
    "char_ngrams",
    "corpus_fingerprint",
    "entry_document",
    "resolve_scorer",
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
