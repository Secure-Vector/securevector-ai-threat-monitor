"""
Database schema migrations for the SecureVector desktop application.

Provides:
- Automatic schema versioning
- Migration tracking
- Forward migrations (no rollback for simplicity)
"""

import logging
import sqlite3
import re
from datetime import datetime

from securevector.app.database.connection import DatabaseConnection
from securevector.app.database.models import (
    CURRENT_SCHEMA_VERSION,
    SCHEMA_DESCRIPTION,
    SCHEMA_SQL,
    MIGRATION_V12_SQL,
    MIGRATION_V13_SQL,
    MIGRATION_V18_SQL,
    MIGRATION_V19_SQL,
    MIGRATION_V29_SQL,
    MIGRATION_V30_SQL,
    MIGRATION_V31_SQL,
    MIGRATION_V34_SQL,
    MIGRATION_V35_SQL,
    MIGRATION_V47_SQL,
)

logger = logging.getLogger(__name__)


class MigrationError(Exception):
    """Raised when a migration fails."""

    pass


async def get_current_version(db: DatabaseConnection) -> int:
    """
    Get the current schema version from the database.

    Args:
        db: Database connection.

    Returns:
        Current schema version, or 0 if no version table exists.
    """
    try:
        row = await db.fetch_one(
            "SELECT MAX(version) as version FROM schema_version"
        )
        return row["version"] if row and row["version"] else 0
    except Exception:
        # Table doesn't exist yet
        return 0


async def record_migration(
    db: DatabaseConnection, version: int, description: str
) -> None:
    """
    Record a migration in the schema_version table.

    Args:
        db: Database connection.
        version: Schema version number.
        description: Migration description.
    """
    await db.execute(
        """
        INSERT INTO schema_version (version, applied_at, description)
        VALUES (?, ?, ?)
        """,
        (version, datetime.utcnow().isoformat(), description),
    )
    logger.info(f"Recorded migration v{version}: {description}")


async def apply_initial_schema(db: DatabaseConnection) -> None:
    """
    Apply the initial database schema.

    Args:
        db: Database connection.
    """
    logger.info("Applying initial database schema...")

    # Execute schema SQL (multiple statements)
    conn = await db.connect()
    await conn.executescript(SCHEMA_SQL)

    # Record the migration
    await record_migration(db, 1, SCHEMA_DESCRIPTION)

    logger.info("Initial schema applied successfully")


async def run_migrations(db: DatabaseConnection) -> int:
    """
    Run all pending migrations.

    Args:
        db: Database connection.

    Returns:
        Final schema version after migrations.

    Raises:
        MigrationError: If migration fails.
    """
    current_version = await get_current_version(db)
    logger.info(f"Current schema version: {current_version}")

    if current_version == 0:
        # Fresh database - apply initial schema
        await apply_initial_schema(db)
        current_version = 1

    # Apply any additional migrations
    while current_version < CURRENT_SCHEMA_VERSION:
        next_version = current_version + 1
        logger.info(f"Applying migration to v{next_version}...")

        try:
            await apply_migration(db, next_version)
            current_version = next_version
        except Exception as e:
            logger.error(f"Migration to v{next_version} failed: {e}")
            raise MigrationError(
                f"Failed to migrate to version {next_version}: {e}"
            ) from e

    logger.info(f"Database schema is at version {current_version}")
    return current_version


async def apply_migration(db: DatabaseConnection, version: int) -> None:
    """
    Apply a specific migration.

    Args:
        db: Database connection.
        version: Target schema version.

    Raises:
        MigrationError: If migration version is unknown.
    """
    migrations = {
        2: migrate_to_v2,
        3: migrate_to_v3,
        4: migrate_to_v4,
        5: migrate_to_v5,
        6: migrate_to_v6,
        7: migrate_to_v7,
        8: migrate_to_v8,
        9: migrate_to_v9,
        10: migrate_to_v10,
        11: migrate_to_v11,
        12: migrate_to_v12,
        13: migrate_to_v13,
        14: migrate_to_v14,
        15: migrate_to_v15,
        16: migrate_to_v16,
        17: migrate_to_v17,
        18: migrate_to_v18,
        19: migrate_to_v19,
        20: migrate_to_v20,
        21: migrate_to_v21,
        22: migrate_to_v22,
        23: migrate_to_v23,
        24: migrate_to_v24,
        25: migrate_to_v25,
        26: migrate_to_v26,
        27: migrate_to_v27,
        28: migrate_to_v28,
        29: migrate_to_v29,
        30: migrate_to_v30,
        31: migrate_to_v31,
        32: migrate_to_v32,
        33: migrate_to_v33,
        34: migrate_to_v34,
        35: migrate_to_v35,
        36: migrate_to_v36,
        37: migrate_to_v37,
        38: migrate_to_v38,
        39: migrate_to_v39,
        40: migrate_to_v40,
        41: migrate_to_v41,
        42: migrate_to_v42,
        43: migrate_to_v43,
        44: migrate_to_v44,
        45: migrate_to_v45,
        46: migrate_to_v46,
        47: migrate_to_v47,
        48: migrate_to_v48,
        49: migrate_to_v49,
        50: migrate_to_v50,
        51: migrate_to_v51,
        52: migrate_to_v52,
        53: migrate_to_v53,
        54: migrate_to_v54,
        55: migrate_to_v55,
        56: migrate_to_v56,
        57: migrate_to_v57,
        58: migrate_to_v58,
        59: migrate_to_v59,
        60: migrate_to_v60,
        61: migrate_to_v61,
        62: migrate_to_v62,
        63: migrate_to_v63,
        64: migrate_to_v64,
        65: migrate_to_v65,
        66: migrate_to_v66,
        67: migrate_to_v67,
        68: migrate_to_v68,
        69: migrate_to_v69,
        70: migrate_to_v70,
    }

    if version in migrations:
        await migrations[version](db)
    else:
        raise MigrationError(f"Unknown migration version: {version}")


async def migrate_to_v2(db: DatabaseConnection) -> None:
    """Migration v1 -> v2: Add community rules cache table."""
    from securevector.app.database.models import MIGRATION_V2_SQL

    conn = await db.connect()
    await conn.executescript(MIGRATION_V2_SQL)
    logger.info("Applied migration v2: community rules cache table")


async def migrate_to_v3(db: DatabaseConnection) -> None:
    """Migration v2 -> v3: Add cloud mode fields to app_settings."""
    conn = await db.connect()

    # Check which columns already exist (initial schema may include them)
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    columns_to_add = [
        ("cloud_mode_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("cloud_user_email", "TEXT DEFAULT NULL"),
        ("cloud_connected_at", "TIMESTAMP DEFAULT NULL"),
    ]

    for col_name, col_def in columns_to_add:
        if col_name not in existing_columns:
            await conn.execute(
                f"ALTER TABLE app_settings ADD COLUMN {col_name} {col_def}"
            )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (3, CURRENT_TIMESTAMP, 'Add cloud mode fields to app_settings')"
    )

    logger.info("Applied migration v3: cloud mode fields")


async def migrate_to_v4(db: DatabaseConnection) -> None:
    """Migration v3 -> v4: Add LLM review settings and fields."""
    conn = await db.connect()

    # Add llm_settings column to app_settings
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "llm_settings" not in existing_columns:
        await conn.execute(
            "ALTER TABLE app_settings ADD COLUMN llm_settings TEXT DEFAULT NULL"
        )

    # Add LLM review fields to threat_intel_records
    cursor = await conn.execute("PRAGMA table_info(threat_intel_records)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    llm_columns = [
        ("llm_reviewed", "INTEGER DEFAULT 0"),
        ("llm_agrees", "INTEGER DEFAULT 1"),
        ("llm_confidence", "REAL DEFAULT 0"),
        ("llm_explanation", "TEXT DEFAULT NULL"),
        ("llm_recommendation", "TEXT DEFAULT NULL"),
        ("llm_risk_adjustment", "INTEGER DEFAULT 0"),
        ("llm_model_used", "TEXT DEFAULT NULL"),
        ("llm_tokens_used", "INTEGER DEFAULT 0"),
    ]

    for col_name, col_def in llm_columns:
        if col_name not in existing_columns:
            await conn.execute(
                f"ALTER TABLE threat_intel_records ADD COLUMN {col_name} {col_def}"
            )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (4, CURRENT_TIMESTAMP, 'Add LLM review settings and fields')"
    )

    logger.info("Applied migration v4: LLM review settings")


async def migrate_to_v5(db: DatabaseConnection) -> None:
    """Migration v4 -> v5: Add user_agent column for client tracking."""
    conn = await db.connect()

    # Check if column already exists
    cursor = await conn.execute("PRAGMA table_info(threat_intel_records)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "user_agent" not in existing_columns:
        await conn.execute(
            "ALTER TABLE threat_intel_records ADD COLUMN user_agent TEXT DEFAULT NULL"
        )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (5, CURRENT_TIMESTAMP, 'Add user_agent column for client tracking')"
    )

    logger.info("Applied migration v5: user_agent column")


async def migrate_to_v6(db: DatabaseConnection) -> None:
    """Migration v5 -> v6: Add scan_llm_responses setting for output leakage detection."""
    conn = await db.connect()

    # Check if column already exists
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "scan_llm_responses" not in existing_columns:
        await conn.execute(
            "ALTER TABLE app_settings ADD COLUMN scan_llm_responses INTEGER NOT NULL DEFAULT 1"
        )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (6, CURRENT_TIMESTAMP, 'Add scan_llm_responses setting for output leakage detection')"
    )

    logger.info("Applied migration v6: scan_llm_responses setting")


async def migrate_to_v7(db: DatabaseConnection) -> None:
    """Migration v6 -> v7: Add block_threats setting for proxy blocking mode."""
    conn = await db.connect()

    # Check if column already exists
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "block_threats" not in existing_columns:
        # Default to 0 (disabled) - let users opt in to blocking
        await conn.execute(
            "ALTER TABLE app_settings ADD COLUMN block_threats INTEGER NOT NULL DEFAULT 0"
        )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (7, CURRENT_TIMESTAMP, 'Add block_threats setting for proxy blocking mode')"
    )

    logger.info("Applied migration v7: block_threats setting")


async def migrate_to_v8(db: DatabaseConnection) -> None:
    """Migration v7 -> v8: Add action_taken column to track blocked vs logged threats."""
    conn = await db.connect()

    # Check if column already exists
    cursor = await conn.execute("PRAGMA table_info(threat_intel_records)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "action_taken" not in existing_columns:
        # Default to 'logged' for existing records
        await conn.execute(
            "ALTER TABLE threat_intel_records ADD COLUMN action_taken TEXT DEFAULT 'logged'"
        )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (8, CURRENT_TIMESTAMP, 'Add action_taken column to track blocked vs logged threats')"
    )

    logger.info("Applied migration v8: action_taken column")


async def migrate_to_v9(db: DatabaseConnection) -> None:
    """Migration v8 -> v9: Add tool permissions support."""
    conn = await db.connect()

    # Create tool_essential_overrides table
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tool_essential_overrides (
            tool_id TEXT PRIMARY KEY,
            action TEXT NOT NULL CHECK (action IN ('block', 'allow')),
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    # Add tool_permissions_enabled to app_settings
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "tool_permissions_enabled" not in existing_columns:
        await conn.execute(
            "ALTER TABLE app_settings ADD COLUMN tool_permissions_enabled INTEGER NOT NULL DEFAULT 1"
        )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (9, CURRENT_TIMESTAMP, 'Add tool permissions support')"
    )

    logger.info("Applied migration v9: tool permissions support")


async def migrate_to_v10(db: DatabaseConnection) -> None:
    """Migration v9 -> v10: Add custom tools table."""
    conn = await db.connect()

    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS custom_tools (
            tool_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'custom',
            risk TEXT NOT NULL DEFAULT 'write' CHECK (risk IN ('read','write','delete','admin')),
            default_permission TEXT NOT NULL DEFAULT 'block' CHECK (default_permission IN ('block','allow')),
            description TEXT DEFAULT '',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (10, CURRENT_TIMESTAMP, 'Add custom tools support')"
    )

    logger.info("Applied migration v10: custom tools table")


async def migrate_to_v11(db: DatabaseConnection) -> None:
    """Migration v10 -> v11: Add tool rate limiting."""
    conn = await db.connect()

    # Add rate limit columns to custom_tools (nullable = no limit)
    cursor = await conn.execute("PRAGMA table_info(custom_tools)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    rate_limit_columns = [
        ("rate_limit_max_calls", "INTEGER DEFAULT NULL"),
        ("rate_limit_window_seconds", "INTEGER DEFAULT NULL"),
    ]

    for col_name, col_def in rate_limit_columns:
        if col_name not in existing_columns:
            await conn.execute(
                f"ALTER TABLE custom_tools ADD COLUMN {col_name} {col_def}"
            )

    # Add rate limit columns to tool_essential_overrides too
    cursor = await conn.execute("PRAGMA table_info(tool_essential_overrides)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    for col_name, col_def in rate_limit_columns:
        if col_name not in existing_columns:
            await conn.execute(
                f"ALTER TABLE tool_essential_overrides ADD COLUMN {col_name} {col_def}"
            )

    # Create tool_call_log table for tracking calls
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tool_call_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tool_id TEXT NOT NULL,
            called_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    # Index for fast window queries
    await conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_tool_call_log_lookup
        ON tool_call_log (tool_id, called_at)
        """
    )

    # Record migration
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (11, CURRENT_TIMESTAMP, 'Add tool rate limiting')"
    )

    logger.info("Applied migration v11: tool rate limiting")


async def migrate_to_v12(db: DatabaseConnection) -> None:
    """Migration v11 -> v12: Add LLM cost tracking tables."""
    conn = await db.connect()
    await conn.executescript(MIGRATION_V12_SQL)

    # Add cost_tracking_enabled to app_settings
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    if "cost_tracking_enabled" not in existing_columns:
        await conn.execute(
            "ALTER TABLE app_settings ADD COLUMN cost_tracking_enabled INTEGER NOT NULL DEFAULT 1"
        )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (12, CURRENT_TIMESTAMP, 'Add LLM cost tracking tables')"
    )

    logger.info("Applied migration v12: LLM cost tracking tables")

    # Seed pricing on fresh installs
    await load_model_pricing(db)


async def migrate_to_v13(db: DatabaseConnection) -> None:
    """Migration v12 -> v13: Add budget limits for cost control."""
    conn = await db.connect()
    await conn.executescript(MIGRATION_V13_SQL)

    # Add global budget columns to app_settings
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    existing_columns = {row[1] for row in await cursor.fetchall()}

    budget_columns = [
        ("daily_budget_usd", "REAL DEFAULT NULL"),
        ("budget_action", "TEXT DEFAULT 'warn'"),
    ]
    for col_name, col_def in budget_columns:
        if col_name not in existing_columns:
            await conn.execute(
                f"ALTER TABLE app_settings ADD COLUMN {col_name} {col_def}"
            )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (13, CURRENT_TIMESTAMP, 'Add budget limits for cost control')"
    )
    logger.info("Applied migration v13: budget limits")


async def migrate_to_v14(db: DatabaseConnection) -> None:
    """Migration v13 -> v14: Add input_cached_tokens column to llm_cost_records."""
    conn = await db.connect()
    # ALTER TABLE doesn't support IF NOT EXISTS in SQLite — check first
    cursor = await conn.execute("PRAGMA table_info(llm_cost_records)")
    existing_columns = {row[1] for row in await cursor.fetchall()}
    if "input_cached_tokens" not in existing_columns:
        await conn.execute(
            "ALTER TABLE llm_cost_records ADD COLUMN input_cached_tokens INTEGER NOT NULL DEFAULT 0"
        )
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) VALUES (14, CURRENT_TIMESTAMP, 'Add cached token tracking')"
    )
    logger.info("Applied migration v14: cached token tracking")


async def migrate_to_v15(db: DatabaseConnection) -> None:
    """Migration v14 -> v15: Add tool call audit log for full block/allow history."""
    conn = await db.connect()

    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tool_call_audit (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            tool_id      TEXT NOT NULL,
            function_name TEXT NOT NULL,
            action       TEXT NOT NULL CHECK (action IN ('block', 'allow', 'log_only')),
            risk         TEXT,
            reason       TEXT,
            is_essential INTEGER NOT NULL DEFAULT 0,
            args_preview TEXT,
            called_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    await conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_tool_call_audit_lookup
        ON tool_call_audit (action, called_at)
        """
    )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (15, CURRENT_TIMESTAMP, 'Add tool call audit log')"
    )

    logger.info("Applied migration v15: tool call audit log")


async def migrate_to_v16(db: DatabaseConnection) -> None:
    """Migration v15 -> v16: Seed model pricing reference data."""
    count = await load_model_pricing(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (16, CURRENT_TIMESTAMP, 'Seed model pricing reference data')"
    )
    logger.info(f"Applied migration v16: seeded {count} model pricing entries")


async def load_model_pricing(db: DatabaseConnection) -> int:
    """
    Load model pricing from YAML file into the model_pricing table.

    Reads pricing/model_pricing.yml and upserts all entries.
    """
    from pathlib import Path
    import yaml

    # Check multiple possible locations (same pattern as load_community_rules)
    pricing_paths = [
        Path(__file__).parent.parent.parent / "pricing" / "model_pricing.yml",
        Path(__file__).parent.parent.parent.parent / "pricing" / "model_pricing.yml",
        Path(__file__).parent.parent / "pricing" / "model_pricing.yml",
    ]

    pricing_path = None
    for p in pricing_paths:
        if p.exists():
            pricing_path = p
            logger.info(f"Found model pricing at: {pricing_path}")
            break

    if not pricing_path:
        logger.warning(f"Model pricing YAML not found. Checked: {pricing_paths}")
        return 0

    # Check if model_pricing table exists
    try:
        row = await db.fetch_one(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='model_pricing'"
        )
        if not row:
            logger.debug("model_pricing table not found, skipping pricing load")
            return 0
    except Exception as e:
        logger.warning(f"Error checking for model_pricing table: {e}")
        return 0

    try:
        with open(pricing_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except Exception as e:
        logger.warning(f"Failed to read model_pricing.yml: {e}")
        return 0

    # Cache rate columns arrive with v68; a load during an older migration
    # step writes the base rates only.
    try:
        cur = await (await db.connect()).execute("PRAGMA table_info(model_pricing)")
        pricing_cols = {row[1] for row in await cur.fetchall()}
        has_cache_cols = "cache_read_per_million" in pricing_cols
        has_long_col = "long_context_json" in pricing_cols
    except Exception:  # noqa: BLE001
        has_cache_cols = has_long_col = False

    loaded_count = 0
    for provider_entry in data.get("providers", []):
        provider = provider_entry.get("provider", "")
        if not provider:
            continue

        for model in provider_entry.get("models", []):
            model_id = model.get("model_id", "")
            if not model_id:
                continue

            pricing_id = f"{provider}/{model_id}"
            display_name = model.get("display_name", model_id)
            input_per_million = float(model.get("input_per_million", 0.0))
            output_per_million = float(model.get("output_per_million", 0.0))
            effective_date = model.get("effective_date")
            verified_at = model.get("verified_at")
            source_url = provider_entry.get("source_url")
            cache_read = model.get("cache_read_per_million")
            cache_write = model.get("cache_write_per_million")
            cache_read = float(cache_read) if cache_read is not None else None
            cache_write = float(cache_write) if cache_write is not None else None

            try:
                # Upsert — if YAML has newer prices for an existing model, update them.
                # This is what makes "pip install --upgrade + restart" propagate pricing changes.
                await db.execute(
                    """
                    INSERT INTO model_pricing
                    (id, provider, model_id, display_name, input_per_million, output_per_million,
                     effective_date, verified_at, source_url, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(id) DO UPDATE SET
                        display_name = excluded.display_name,
                        input_per_million = excluded.input_per_million,
                        output_per_million = excluded.output_per_million,
                        effective_date = excluded.effective_date,
                        verified_at = excluded.verified_at,
                        source_url = excluded.source_url,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (pricing_id, provider, model_id, display_name, input_per_million,
                     output_per_million, effective_date, verified_at, source_url),
                )
                if has_cache_cols:
                    await db.execute(
                        "UPDATE model_pricing SET cache_read_per_million = ?, "
                        "cache_write_per_million = ? WHERE id = ?",
                        (cache_read, cache_write, pricing_id),
                    )
                if has_long_col:
                    from securevector.app.database.repositories.costs import long_context_json
                    await db.execute(
                        "UPDATE model_pricing SET long_context_json = ? WHERE id = ?",
                        (long_context_json(model.get("long_context")), pricing_id),
                    )
                loaded_count += 1
            except Exception as e:
                logger.warning(f"Failed to upsert pricing for {pricing_id}: {e}")

    if loaded_count > 0:
        logger.info(f"Loaded {loaded_count} model pricing entries")

    return loaded_count


async def migrate_to_v17(db: DatabaseConnection) -> None:
    """Migration v16 -> v17: Default block_threats to disabled (opt-in)."""
    conn = await db.connect()
    await conn.execute("UPDATE app_settings SET block_threats = 0")
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (17, CURRENT_TIMESTAMP, 'Default block_threats to disabled')"
    )
    logger.info("Applied migration v17: block_threats defaulted to disabled")

    # Also patch svconfig.yml so apply_config_to_db (called after migrations)
    # doesn't read block_mode: true and override the DB back to enabled.
    try:
        from securevector.app.utils.config_file import get_config_path
        config_path = get_config_path()
        if config_path.exists():
            content = config_path.read_text(encoding="utf-8")
            if "block_mode: true" in content:
                content = content.replace("block_mode: true", "block_mode: false")
                config_path.write_text(content, encoding="utf-8")
                logger.info("Migration v17: patched svconfig.yml block_mode to false")
    except Exception as e:
        logger.warning(f"Migration v17: could not patch svconfig.yml: {e}")


async def migrate_to_v18(db: DatabaseConnection) -> None:
    """Migration v17 -> v18: Add skill scan records table for OpenClaw Skill Scanner."""
    conn = await db.connect()
    await conn.executescript(MIGRATION_V18_SQL)
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (18, CURRENT_TIMESTAMP, 'Add skill scan records table')"
    )
    logger.info("Applied migration v18: skill scan records table")


async def migrate_to_v19(db: DatabaseConnection) -> None:
    """Migration v18 -> v19: Add skill permissions and policy engine tables."""
    conn = await db.connect()
    await conn.executescript(MIGRATION_V19_SQL)

    # Seed default permissions from policy_defaults
    await _seed_skill_permissions(db)
    await _seed_trusted_publishers(db)

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (19, CURRENT_TIMESTAMP, 'Add skill permissions and policy engine tables')"
    )
    logger.info("Applied migration v19: skill permissions and policy engine tables")


async def _seed_skill_permissions(db: DatabaseConnection) -> None:
    """Seed skill_permissions table with defaults from policy_defaults.py."""
    from securevector.app.services.policy_defaults import (
        NETWORK_PERMISSIONS,
        ENV_VAR_PERMISSIONS,
        FILE_PATH_PERMISSIONS,
        SHELL_COMMAND_PERMISSIONS,
    )

    category_map = [
        ("network", NETWORK_PERMISSIONS),
        ("env_var", ENV_VAR_PERMISSIONS),
        ("file_path", FILE_PATH_PERMISSIONS),
        ("shell_command", SHELL_COMMAND_PERMISSIONS),
    ]

    count = 0
    for category, permissions in category_map:
        for pattern, classification, label in permissions:
            await db.execute(
                """
                INSERT OR IGNORE INTO skill_permissions
                    (category, pattern, classification, label, is_default, enabled)
                VALUES (?, ?, ?, ?, 1, 1)
                """,
                (category, pattern, classification, label),
            )
            count += 1

    logger.info(f"Seeded {count} default skill permissions")


async def _seed_trusted_publishers(db: DatabaseConnection) -> None:
    """Seed skill_trusted_publishers table with defaults."""
    from securevector.app.services.policy_defaults import TRUSTED_PUBLISHERS

    for publisher_name, trust_level in TRUSTED_PUBLISHERS:
        await db.execute(
            """
            INSERT OR IGNORE INTO skill_trusted_publishers
                (publisher_name, trust_level, is_default)
            VALUES (?, ?, 1)
            """,
            (publisher_name, trust_level),
        )

    logger.info(f"Seeded {len(TRUSTED_PUBLISHERS)} trusted publishers")


# ---------------------------------------------------------------------------
# v20 — Hash-chain tool_call_audit for tamper-evidence
# ---------------------------------------------------------------------------
#
# Context (PR #46 / @desiorac review comment):
#     Tool call logs stored on disk can be modified after the fact. If a
#     compromised agent rewrites its own audit log, you lose the forensic
#     value. We committed to: hash-chained rows (catches casual tampering
#     + disk corruption; doesn't stop a determined local attacker who
#     recomputes the chain — off-host tamper evidence is the customer's
#     choice via the SIEM forwarder, not a bundled-in SV cloud sync).
#
# Design:
#     Each row gets three new columns:
#       seq        — monotonically increasing chain position (1, 2, 3, ...)
#       prev_hash  — hex SHA-256 of the previous row's row_hash
#       row_hash   — hex SHA-256 of a canonical serialization of THIS row's
#                    immutable fields combined with prev_hash. Defined as:
#                        SHA-256(
#                            prev_hash +
#                            "\n" + seq +
#                            "\n" + tool_id +
#                            "\n" + function_name +
#                            "\n" + action +
#                            "\n" + (risk or "") +
#                            "\n" + (reason or "") +
#                            "\n" + str(is_essential) +
#                            "\n" + (args_preview or "") +
#                            "\n" + called_at
#                        )
#     For the first row in the chain prev_hash is "GENESIS".
#
#     The migration backfills existing rows in id-order so the chain is
#     valid from the moment v20 is applied.
# ---------------------------------------------------------------------------
async def migrate_to_v20(db: DatabaseConnection) -> None:
    """v19 -> v20: hash-chain tool_call_audit rows for tamper-evidence."""
    import hashlib

    conn = await db.connect()

    # Add columns (nullable initially so we can backfill before making them required)
    await conn.execute("ALTER TABLE tool_call_audit ADD COLUMN seq INTEGER")
    await conn.execute("ALTER TABLE tool_call_audit ADD COLUMN prev_hash TEXT")
    await conn.execute("ALTER TABLE tool_call_audit ADD COLUMN row_hash TEXT")

    # Backfill the chain over existing rows in id-order.
    # SECURITY NOTE: these pre-v20 rows were written without integrity
    # protection — the chain merely certifies their state at v20-upgrade time,
    # not their authenticity before that. This is the honest behavior.
    cursor = await conn.execute(
        """
        SELECT id, tool_id, function_name, action,
               COALESCE(risk, '') AS risk,
               COALESCE(reason, '') AS reason,
               is_essential,
               COALESCE(args_preview, '') AS args_preview,
               called_at
        FROM tool_call_audit
        ORDER BY id ASC
        """
    )
    rows = await cursor.fetchall()

    prev_hash = "GENESIS"
    seq = 0
    for row in rows:
        seq += 1
        canonical = "\n".join([
            prev_hash,
            str(seq),
            str(row["tool_id"]),
            str(row["function_name"]),
            str(row["action"]),
            str(row["risk"]),
            str(row["reason"]),
            str(row["is_essential"]),
            str(row["args_preview"]),
            str(row["called_at"]),
        ])
        row_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        await conn.execute(
            "UPDATE tool_call_audit SET seq = ?, prev_hash = ?, row_hash = ? WHERE id = ?",
            (seq, prev_hash, row_hash, row["id"]),
        )
        prev_hash = row_hash

    # Index on seq for fast tail lookup when appending.
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_seq ON tool_call_audit (seq)"
    )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (20, CURRENT_TIMESTAMP, 'Hash-chain tool_call_audit rows for tamper-evidence')"
    )
    logger.info(f"Applied migration v20: hash-chained {seq} existing audit row(s)")


# ---------------------------------------------------------------------------
# v21 — Stable per-device identifier on every scan and audit row
# ---------------------------------------------------------------------------
#
# The scan and audit tables previously identified *agents* (via
# source_identifier / session_id / request_id) but not *devices*.
# Enterprise customers running SecureVector across a fleet need to slice
# threat activity by laptop, so we add a `device_id` column to both
# tables and stamp every new row with the stable ID from
# `securevector.app.utils.device_id.get_device_id()`.
#
# device_id is derived from the OS machine identifier (IOPlatformUUID /
# /etc/machine-id / MachineGuid), SHA-256-hashed with a namespace
# prefix. Stable across app reinstalls on the same machine. Cached in
# `{app_data}/.device_id` so the OS fetch happens at most once.
#
# The hash chain canonical serialization is intentionally UNCHANGED —
# we treat device_id as metadata, not as material in the chain. Adding
# it to the canonical string would break verify_audit_chain() for every
# already-backfilled row. Tamper evidence still covers the fields that
# matter (action / risk / reason / args_preview).
async def migrate_to_v21(db: DatabaseConnection) -> None:
    """v20 -> v21: device_id column on threat_intel_records + tool_call_audit.

    Both ALTER statements are idempotent via PRAGMA table_info so
    migrating a DB that already has the column (e.g. re-running on a
    restored backup) is a no-op.

    Existing rows keep device_id = NULL. Backfilling them would be
    misleading — we can't retroactively know which device wrote a row
    that predates the column. The UI / forwarders handle NULL as
    'unknown device'.
    """
    conn = await db.connect()

    for table in ("threat_intel_records", "tool_call_audit"):
        cur = await conn.execute(f"PRAGMA table_info({table})")
        existing = {row[1] for row in await cur.fetchall()}
        if "device_id" not in existing:
            await conn.execute(
                f"ALTER TABLE {table} ADD COLUMN device_id TEXT DEFAULT NULL"
            )

    # Index so dashboards can filter efficiently per device.
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_threat_intel_device "
        "ON threat_intel_records (device_id)"
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_device "
        "ON tool_call_audit (device_id)"
    )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (21, CURRENT_TIMESTAMP, 'Device ID on scans + audit rows')"
    )
    logger.info("Applied migration v21: device_id columns + indexes")


# ---------------------------------------------------------------------------
# v22 — external_forwarders config table (SIEM export)
# ---------------------------------------------------------------------------
async def migrate_to_v22(db: DatabaseConnection) -> None:
    """v21 -> v22: external SIEM forwarders config table.

    Stores one row per user-configured destination (Splunk HEC, Datadog,
    generic webhook, OTLP/HTTP). Secrets themselves are NEVER stored
    here — only a `secret_ref` that resolves to a 0o600 file in the app
    data dir, so an exfil of this SQLite file gives URLs and names but
    no tokens.
    """
    conn = await db.connect()

    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS external_forwarders (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            kind                TEXT    NOT NULL CHECK (kind IN ('webhook', 'splunk_hec', 'datadog', 'otlp_http')),
            name                TEXT    NOT NULL,
            url                 TEXT    NOT NULL,
            secret_ref          TEXT,
            headers_json        TEXT,
            event_filter        TEXT    NOT NULL DEFAULT 'threats_only' CHECK (event_filter IN ('all', 'threats_only', 'audits_only')),
            include_tool_audits INTEGER NOT NULL DEFAULT 1,
            redaction_level     TEXT    NOT NULL DEFAULT 'standard' CHECK (redaction_level IN ('standard', 'minimal')),
            enabled             INTEGER NOT NULL DEFAULT 1,
            created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_success_at     TIMESTAMP,
            last_failure_at     TIMESTAMP,
            last_error          TEXT,
            consecutive_fails   INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_external_forwarders_enabled "
        "ON external_forwarders (enabled, id)"
    )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (22, CURRENT_TIMESTAMP, 'External SIEM forwarders config')"
    )
    logger.info("Applied migration v22: external_forwarders")


# ---------------------------------------------------------------------------
# v23 — external_forward_outbox (per-destination queue)
# ---------------------------------------------------------------------------
async def migrate_to_v23(db: DatabaseConnection) -> None:
    """v22 -> v23: per-destination outbox for SIEM forwarding.

    Fan-out model: one enqueue at the call site produces N outbox rows
    (one per enabled forwarder that passes the event filter). Each row
    is delivered independently, so a failing Datadog destination never
    blocks Splunk. ON DELETE CASCADE means removing a forwarder wipes
    its queued rows automatically.
    """
    conn = await db.connect()

    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS external_forward_outbox (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            forwarder_id  INTEGER NOT NULL REFERENCES external_forwarders(id) ON DELETE CASCADE,
            kind          TEXT NOT NULL CHECK (kind IN ('scan', 'output_scan', 'tool_audit')),
            payload_json  TEXT NOT NULL,
            created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            attempts      INTEGER NOT NULL DEFAULT 0,
            delivered_at  TIMESTAMP,
            last_error    TEXT
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending "
        "ON external_forward_outbox (forwarder_id, delivered_at, id) "
        "WHERE delivered_at IS NULL"
    )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (23, CURRENT_TIMESTAMP, 'External SIEM forward outbox')"
    )
    logger.info("Applied migration v23: external_forward_outbox")


# ---------------------------------------------------------------------------
# v24 — Global SIEM forwarding kill-switch
# ---------------------------------------------------------------------------
#
# Per-destination `enabled` on external_forwarders already lets a user turn
# individual destinations off. This adds a SINGLE global switch so a user
# can pause ALL outbound forwarding in one click without touching each
# destination row. Checked at enqueue time in the `_siem_enqueue_*`
# helpers — when off, the call returns immediately, nothing lands in the
# outbox, and the background forwarder never wakes for that event.
#
# In-flight outbox rows from before the flip still drain — we don't strand
# rows. Re-enabling resumes new-event capture.
async def migrate_to_v24(db: DatabaseConnection) -> None:
    """v23 -> v24: global SIEM forwarding enable flag on app_settings."""
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(app_settings)")
    existing = {row[1] for row in await cur.fetchall()}
    if "siem_forwarding_enabled" not in existing:
        await conn.execute(
            "ALTER TABLE app_settings "
            "ADD COLUMN siem_forwarding_enabled INTEGER NOT NULL DEFAULT 1"
        )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (24, CURRENT_TIMESTAMP, 'Global SIEM forwarding kill-switch')"
    )
    logger.info("Applied migration v24: siem_forwarding_enabled flag")


# ---------------------------------------------------------------------------
# v25 — Allow `full` redaction level on SIEM forwarders
# ---------------------------------------------------------------------------
#
# The v22 constraint was CHECK redaction_level IN ('standard', 'minimal'). To
# let SOC teams receive the actual prompt text + LLM output + matched
# patterns in their own SIEM (class 2001 raw_data + unmapped.llm_output),
# we add a third tier: `full`.
#
# SQLite doesn't support ALTER COLUMN DROP CONSTRAINT, so the migration
# rebuilds the table: copy → drop → rename. Same idempotency guard as
# every other column-level migration here.
async def migrate_to_v25(db: DatabaseConnection) -> None:
    """v24 -> v25: relax external_forwarders.redaction_level to allow 'full'."""
    conn = await db.connect()

    # If a fresh schema already permits 'full', short-circuit. We key on
    # the presence of an existing forwarder with redaction_level='full' —
    # if none and the CHECK is tight, the rebuild below handles the rest.
    cur = await conn.execute("PRAGMA table_info(external_forwarders)")
    cols = await cur.fetchall()
    # Close before the rebuild: an open statement on this connection makes
    # the DROP TABLE below fail with "database table is locked", and on
    # older Pythons when the cursor is finalized depends on GC timing.
    await cur.close()
    if not cols:
        # Table doesn't exist on this DB yet — nothing to do. A later
        # migrate_to_v22 run on an older install will create it with the
        # new CHECK.
        await conn.execute(
            "INSERT INTO schema_version (version, applied_at, description) "
            "VALUES (25, CURRENT_TIMESTAMP, 'SIEM forwarder redaction_level full tier (no-op: table absent)')"
        )
        logger.info("Applied migration v25: no external_forwarders table yet, skipped")
        return

    # Rebuild with the new CHECK. Must drop dependent FK before recreating
    # since external_forward_outbox references external_forwarders(id).
    rebuild = """
            -- Always start from a fresh staging table. Without this drop,
            -- a crash between `INSERT INTO ..._v25 SELECT FROM external_forwarders`
            -- and `DROP TABLE external_forwarders` would, on retry, double
            -- every config row: the staging table still holds the first
            -- round and the SELECT re-inserts them. Drop-first makes the
            -- migration idempotent under replay.
            DROP TABLE IF EXISTS external_forwarders_v25;

            CREATE TABLE external_forwarders_v25 (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                kind                TEXT    NOT NULL CHECK (kind IN ('webhook', 'splunk_hec', 'datadog', 'otlp_http')),
                name                TEXT    NOT NULL,
                url                 TEXT    NOT NULL,
                secret_ref          TEXT,
                headers_json        TEXT,
                event_filter        TEXT    NOT NULL DEFAULT 'threats_only' CHECK (event_filter IN ('all', 'threats_only', 'audits_only')),
                include_tool_audits INTEGER NOT NULL DEFAULT 1,
                redaction_level     TEXT    NOT NULL DEFAULT 'standard' CHECK (redaction_level IN ('standard', 'minimal', 'full')),
                enabled             INTEGER NOT NULL DEFAULT 1,
                created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_success_at     TIMESTAMP,
                last_failure_at     TIMESTAMP,
                last_error          TEXT,
                consecutive_fails   INTEGER NOT NULL DEFAULT 0
            );

            INSERT INTO external_forwarders_v25
            SELECT id, kind, name, url, secret_ref, headers_json, event_filter,
                   include_tool_audits, redaction_level, enabled, created_at,
                   updated_at, last_success_at, last_failure_at, last_error,
                   consecutive_fails
              FROM external_forwarders;

            DROP TABLE external_forwarders;
            ALTER TABLE external_forwarders_v25 RENAME TO external_forwarders;

            CREATE INDEX IF NOT EXISTS idx_external_forwarders_enabled
              ON external_forwarders (enabled, id);
            """
    await conn.execute("PRAGMA foreign_keys = OFF")
    try:
        try:
            await conn.executescript(rebuild)
        except sqlite3.OperationalError as e:
            if "locked" not in str(e).lower():
                raise
            # A read statement not yet finalized on this connection blocks
            # the DROP. Finalize what is unreferenced and run it again: the
            # script starts by dropping its staging table, so a replay is safe.
            import gc
            gc.collect()
            await conn.executescript(rebuild)
    finally:
        await conn.execute("PRAGMA foreign_keys = ON")

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (25, CURRENT_TIMESTAMP, 'SIEM forwarder redaction_level allows full tier')"
    )
    logger.info("Applied migration v25: redaction_level accepts 'full'")


# ---------------------------------------------------------------------------
# v26 — SOC-grade filtering: min_severity threshold + rate limit
# ---------------------------------------------------------------------------
#
# SOC analyst review flagged two alert-fatigue risks: (1) threats_only
# still forwards WARN-level noise, and (2) a misbehaving agent could
# fire thousands of scans/sec with no cap.
#
# Adds two columns to external_forwarders:
#   min_severity         : 'block' | 'detected' | 'warn' — default 'review'
#                          which drops WARN-tier noise. Legacy values
#                          still accepted; see _passes_filter.
#   rate_limit_per_minute: 0 = unlimited (default). When exceeded, new
#                          events are dropped in-window and the next
#                          allowed event carries suppressed_count in
#                          unmapped so the SIEM sees the burst summary.
async def migrate_to_v26(db: DatabaseConnection) -> None:
    """v25 -> v26: SOC-grade filtering on external_forwarders."""
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(external_forwarders)")
    existing = {row[1] for row in await cur.fetchall()}

    if existing:
        # Simple ALTER — no CHECK constraint, validated in Pydantic
        # so we skip another table-rebuild cycle.
        if "min_severity" not in existing:
            await conn.execute(
                "ALTER TABLE external_forwarders "
                "ADD COLUMN min_severity TEXT NOT NULL DEFAULT 'review'"
            )
        if "rate_limit_per_minute" not in existing:
            await conn.execute(
                "ALTER TABLE external_forwarders "
                "ADD COLUMN rate_limit_per_minute INTEGER NOT NULL DEFAULT 0"
            )

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (26, CURRENT_TIMESTAMP, 'SOC filtering: min_severity + rate_limit_per_minute')"
    )
    logger.info("Applied migration v26: min_severity + rate_limit_per_minute")


async def migrate_to_v27(db: DatabaseConnection) -> None:
    """v26 -> v27: Drop CHECK(kind IN (...)) on external_forwarders.

    Rationale: every new destination kind ('file', future brands) would
    otherwise need its own migration just to expand the CHECK list.
    Pydantic at the API layer + Literal at the repo layer already
    enforce the valid kinds, so the CHECK is belt-and-suspenders that
    pays a rebuild cost for no real integrity gain.

    SQLite can't ALTER a CHECK in place — rebuild the table preserving
    all columns, data, and other constraints. Idempotent via a staging
    table name cleanup at the top.
    """
    conn = await db.connect()

    # Skip if the table doesn't exist (fresh install) — new schema
    # created in SCHEMA_SQL won't carry the CHECK.
    cur = await conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='external_forwarders'"
    )
    if not await cur.fetchone():
        await conn.execute(
            "INSERT INTO schema_version (version, applied_at, description) "
            "VALUES (27, CURRENT_TIMESTAMP, 'Drop kind CHECK on external_forwarders')"
        )
        await conn.commit()
        return

    # Inspect current columns so the rebuild preserves v26 additions.
    cur = await conn.execute("PRAGMA table_info(external_forwarders)")
    cols = [row[1] for row in await cur.fetchall()]
    has_min_sev = "min_severity" in cols
    has_rate = "rate_limit_per_minute" in cols

    # Staging cleanup in case a prior attempt left debris.
    await conn.execute("DROP TABLE IF EXISTS external_forwarders_v27")

    # Rebuild with no CHECK on `kind`. Every other constraint preserved.
    extra_cols = ""
    extra_cols_list = ""
    extra_select = ""
    if has_min_sev:
        extra_cols += "    min_severity          TEXT NOT NULL DEFAULT 'review',\n"
        extra_cols_list += ", min_severity"
        extra_select += ", min_severity"
    if has_rate:
        extra_cols += "    rate_limit_per_minute INTEGER NOT NULL DEFAULT 0,\n"
        extra_cols_list += ", rate_limit_per_minute"
        extra_select += ", rate_limit_per_minute"

    await conn.executescript(f"""
        CREATE TABLE external_forwarders_v27 (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            kind                TEXT    NOT NULL,
            name                TEXT    NOT NULL,
            url                 TEXT    NOT NULL,
            secret_ref          TEXT,
            headers_json        TEXT,
            event_filter        TEXT    NOT NULL DEFAULT 'threats_only'
                                CHECK (event_filter IN ('all','threats_only','audits_only')),
            include_tool_audits INTEGER NOT NULL DEFAULT 1,
            redaction_level     TEXT    NOT NULL DEFAULT 'standard'
                                CHECK (redaction_level IN ('minimal','standard','full')),
            enabled             INTEGER NOT NULL DEFAULT 1,
        {extra_cols}    created_at          TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at          TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_success_at     TEXT,
            last_failure_at     TEXT,
            consecutive_fails   INTEGER NOT NULL DEFAULT 0,
            last_error          TEXT
        );

        INSERT INTO external_forwarders_v27
            (id, kind, name, url, secret_ref, headers_json,
             event_filter, include_tool_audits, redaction_level, enabled{extra_cols_list},
             created_at, updated_at, last_success_at, last_failure_at,
             consecutive_fails, last_error)
        SELECT id, kind, name, url, secret_ref, headers_json,
               event_filter, include_tool_audits, redaction_level, enabled{extra_select},
               created_at, updated_at, last_success_at, last_failure_at,
               consecutive_fails, last_error
        FROM external_forwarders;

        DROP TABLE external_forwarders;
        ALTER TABLE external_forwarders_v27 RENAME TO external_forwarders;
    """)

    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (27, CURRENT_TIMESTAMP, 'Drop kind CHECK on external_forwarders (allow new kinds via app-layer validation)')"
    )
    await conn.commit()
    logger.info("Applied migration v27: dropped kind CHECK on external_forwarders")


async def migrate_to_v28(db: DatabaseConnection) -> None:
    """v27 -> v28: Lifetime events_sent counter on external_forwarders.

    Surfaces "total events this destination has received" as a column
    in the UI. Cumulative across app restarts — persists with the row,
    unlike the outbox pending_count which purges after 7 days.

    Simple ALTER — DEFAULT 0 backfills all existing rows.
    """
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(external_forwarders)")
    cols = {row[1] for row in await cur.fetchall()}
    if cols and "events_sent" not in cols:
        await conn.execute(
            "ALTER TABLE external_forwarders "
            "ADD COLUMN events_sent INTEGER NOT NULL DEFAULT 0"
        )
    await conn.execute(
        "INSERT INTO schema_version (version, applied_at, description) "
        "VALUES (28, CURRENT_TIMESTAMP, 'external_forwarders.events_sent lifetime counter')"
    )
    await conn.commit()
    logger.info("Applied migration v28: events_sent counter on external_forwarders")


async def migrate_to_v29(db: DatabaseConnection) -> None:
    """v28 -> v29: synced_tool_rules — cloud-pushed policy bundle layer.

    active-mcp-and-policy-sync bundle. Cloud bundles delivered via
    /policy/sync long-poll get deserialised into this table. Tool
    Permissions reads from here at request time and computes
    `effective_action = synced_rule (cloud) > local user rule > default`.

    All synced_tool_rules rows are wiped and rewritten on every successful
    bundle apply — not incrementally migrated. The unique (policy_id,
    tool_id) constraint catches duplicate rules within a bundle.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V29_SQL)
    await conn.commit()
    logger.info("Applied migration v29: synced_tool_rules table")


async def migrate_to_v30(db: DatabaseConnection) -> None:
    """v29 -> v30: surface human-readable policy_name on synced bundles.

    Without this column the local MCP Policies sidebar page can only show the
    opaque pol_<hex> id. cloud_sync writes policy_name on every bundle apply
    so existing v29 rows fill in naturally on the next /policy/sync — the
    NULL default keeps the migration backward-compatible.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V30_SQL)
    await conn.commit()
    logger.info("Applied migration v30: synced_tool_rules.policy_name column")


async def migrate_to_v31(db: DatabaseConnection) -> None:
    """v30 -> v31: store signed bundle envelope for tamper-detect re-verify.

    Adds the `synced_bundle_envelope` table that holds the raw signed
    bundle JSON + HS256 signature alongside `synced_tool_rules`. The
    cloud_sync loop now re-verifies the envelope on every poll and on
    app startup; if a local user edits `synced_tool_rules` rows directly
    with sqlite3, the signature recomputed over the canonical bundle
    won't match what's stored, the verifier blanks the rules, and the
    MCP Policies page surfaces a red tamper banner.

    Existing v30 deployments have an empty envelope table after this
    migration — the next successful /policy/sync poll populates it, at
    which point tamper detection becomes active. Until then the page
    behaves identically to v30.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V31_SQL)
    await conn.commit()
    logger.info("Applied migration v31: synced_bundle_envelope table")


# active-guard-plugin bundle. Adds the column that identifies which agent
# runtime emitted an audit row — `claude-code` for the new plugin,
# `openclaw` for the existing one (column stays NULL on legacy OpenClaw
# rows; backfill is deliberately skipped, matching the v21 device_id
# precedent — see comment above migrate_to_v21).
#
# Not added to the v20 hash-chain canonical serialization. Treating
# runtime_kind as material would break verify_audit_chain() for every
# row written before v32 lands.
async def migrate_to_v32(db: DatabaseConnection) -> None:
    """v31 -> v32: runtime_kind column on tool_call_audit.

    Idempotent via PRAGMA table_info so re-running on a DB that already
    has the column (e.g. a restored backup) is a no-op. Existing rows
    keep runtime_kind = NULL — meaning 'pre-v32, runtime unknown'.
    """
    conn = await db.connect()

    cur = await conn.execute("PRAGMA table_info(tool_call_audit)")
    existing = {row[1] for row in await cur.fetchall()}
    if "runtime_kind" not in existing:
        await conn.execute(
            "ALTER TABLE tool_call_audit ADD COLUMN runtime_kind TEXT DEFAULT NULL"
        )

    # Index so the fleet view can filter audit rows by runtime efficiently.
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_runtime_kind "
        "ON tool_call_audit (runtime_kind)"
    )

    # INSERT OR IGNORE so a re-invocation on a DB that already recorded v32
    # (partial-state recovery, restored backup) is a no-op rather than a
    # UNIQUE-constraint crash.
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (32, CURRENT_TIMESTAMP, 'runtime_kind on tool_call_audit (Guard plugin family)')"
    )
    logger.info("Applied migration v32: runtime_kind column + index")


async def migrate_to_v33(db: DatabaseConnection) -> None:
    """v32 -> v33: per-tool query index on tool_call_audit.

    The audit dashboard's "recent activity for tool X" query was a sequential
    scan; with built-in tool enforcement landed (#98 + #100) the table grows
    fast enough that the scan crosses the second mark in long-running
    sessions. A composite index on (tool_id, called_at) keeps the lookup
    sub-second.

    Idempotent — `CREATE INDEX IF NOT EXISTS` is a no-op on re-run.
    """
    conn = await db.connect()
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_tool_time "
        "ON tool_call_audit (tool_id, called_at)"
    )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (33, CURRENT_TIMESTAMP, 'idx_tool_call_audit_tool_time per-tool query index')"
    )
    logger.info("Applied migration v33: tool_id × called_at composite index")


async def migrate_to_v34(db: DatabaseConnection) -> None:
    """v33 -> v34: redaction_events audit log.

    Creates the table that backs the local-app Redactions page (sibling
    to Tool Activity / Bill of Tools). One row per redaction performed
    by ``redact_secrets()``; ``redaction_hash`` is SHA-256 of the matched
    substring, never the raw secret. Indices on (redacted_at) + (direction,
    redacted_at) + (pattern_id, redacted_at) keep the aggregation route's
    per-window / per-direction / per-pattern queries sub-second.

    Idempotent — all CREATE statements use IF NOT EXISTS.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V34_SQL)
    logger.info("Applied migration v34: redaction_events table")


async def migrate_to_v35(db: DatabaseConnection) -> None:
    """v34 -> v35: runtime_kind column on redaction_events.

    Lets the Secret Detections page disambiguate which Guard plugin caught
    each secret (claude-code, openclaw, langchain, …). Both plugins already
    populate metadata.runtime_kind on /analyze calls — we just thread it
    through to the audit row.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V35_SQL)
    logger.info("Applied migration v35: runtime_kind on redaction_events")


async def migrate_to_v36(db: DatabaseConnection) -> None:
    """v35 -> v36: agent-run trace-correlation keys on tool_call_audit.

    Adds four nullable, metadata-only columns so the flat audit log can be
    grouped into agent runs → turns for the Agent Run Trace + Agent Map views
    (active-agent-observability bundle, story #141):

      - trace_id        deterministic per-run id (runtime-namespaced SHA-256 of
                        the runtime session id) — see app/utils/trace_id.py
      - session_id      the raw runtime session id the trace is derived from
      - turn_index      0-based position of this row within its run
      - parent_span_id  reserved for future nested spans (always NULL in v1)

    Run-boundary rule (v1): one agent run == one runtime session_id. Rows
    without a session_id keep trace_id = NULL and render as orphan single-span
    runs — no backfill, no history loss.

    CRITICAL: these are metadata only and are deliberately NOT part of the v20
    hash-chain canonical serialization (same precedent as device_id /
    runtime_kind — see migrate_to_v21 / migrate_to_v32). The audit chain and
    verify_audit_chain() are untouched.

    Idempotent via PRAGMA table_info so re-running on a DB that already has the
    columns (restored backup, partial-state recovery) is a no-op.
    """
    conn = await db.connect()

    cur = await conn.execute("PRAGMA table_info(tool_call_audit)")
    existing = {row[1] for row in await cur.fetchall()}
    for col in ("trace_id", "session_id", "turn_index", "parent_span_id"):
        if col not in existing:
            col_type = "INTEGER" if col == "turn_index" else "TEXT"
            await conn.execute(
                f"ALTER TABLE tool_call_audit ADD COLUMN {col} {col_type} DEFAULT NULL"
            )

    # Group-by-run lookups (trace view) and per-session correlation are the
    # hot paths the read routes hit; index both.
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_trace "
        "ON tool_call_audit (trace_id, turn_index)"
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_session "
        "ON tool_call_audit (session_id)"
    )

    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (36, CURRENT_TIMESTAMP, "
        "'agent-run trace keys on tool_call_audit "
        "(trace_id/session_id/turn_index/parent_span_id)')"
    )
    logger.info("Applied migration v36: agent-run trace-correlation keys + indexes")


async def migrate_to_v37(db: DatabaseConnection) -> None:
    """v36 -> v37: per-runtime scope on local tool-permission overrides.

    Adds a nullable ``runtime_kind`` to ``tool_essential_overrides`` so a local
    Block/Allow can target a single agent runtime (e.g. block Bash for Codex
    only) instead of governing every runtime at once. NULL = applies to all
    runtimes (the historical behaviour, preserved for every existing row).

    The /synced-overrides enforcement endpoint filters local rows by the
    requesting runtime (NULL OR == runtime), and each Guard hook now sends its
    own ``?runtime=`` — so a Codex-scoped rule no longer leaks to Claude Code.

    Idempotent via PRAGMA table_info.
    """
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(tool_essential_overrides)")
    existing = {row[1] for row in await cur.fetchall()}
    if "runtime_kind" not in existing:
        await conn.execute(
            "ALTER TABLE tool_essential_overrides ADD COLUMN runtime_kind TEXT DEFAULT NULL"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (37, CURRENT_TIMESTAMP, "
        "'per-runtime scope (runtime_kind) on tool_essential_overrides')"
    )
    logger.info("Applied migration v37: per-runtime override scope")


async def migrate_to_v38(db: DatabaseConnection) -> None:
    """v37 -> v38: SecureVector Guardian (local ML detection) kill-switch.

    Adds ``guardian_ml_enabled`` to ``app_settings`` — default ON. Guardian
    runs in parallel with the regex rules as a high-precision additive
    signal; this flag lets the user turn the ML layer off from Settings
    without touching environment variables. Same global-kill-switch shape
    as v24's ``siem_forwarding_enabled``.

    Idempotent via PRAGMA table_info.
    """
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(app_settings)")
    existing = {row[1] for row in await cur.fetchall()}
    if "guardian_ml_enabled" not in existing:
        await conn.execute(
            "ALTER TABLE app_settings "
            "ADD COLUMN guardian_ml_enabled INTEGER NOT NULL DEFAULT 1"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (38, CURRENT_TIMESTAMP, "
        "'guardian_ml_enabled — Guardian ML detection kill-switch in app_settings')"
    )
    logger.info("Applied migration v38: guardian_ml_enabled flag")


async def migrate_to_v39(db: DatabaseConnection) -> None:
    """v38 -> v39: per-call ``request_id`` correlation key on tool_call_audit.

    The detection-source labels (Rule / ML / Rule+ML) on Agent Runs / Agent
    Map join a tool-call span back to the threat_intel_records its /analyze
    scans produced. The Guard plugins stamp one correlation id per tool call
    on BOTH the call-audit row and the /analyze posts; this column stores it
    on the audit side (threat_intel_records.request_id already exists and is
    indexed).

    Metadata only — deliberately NOT part of the v20 hash-chain canonical
    serialization (same precedent as device_id / runtime_kind / the v36 trace
    keys). Nullable, no backfill: old rows simply show no detection label.

    Idempotent via PRAGMA table_info, like v36.
    """
    conn = await db.connect()

    cur = await conn.execute("PRAGMA table_info(tool_call_audit)")
    existing = {row[1] for row in await cur.fetchall()}
    if "request_id" not in existing:
        await conn.execute(
            "ALTER TABLE tool_call_audit ADD COLUMN request_id TEXT DEFAULT NULL"
        )
    # The detection-source join filters audit rows by request_id IN (...).
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_call_audit_request_id "
        "ON tool_call_audit (request_id)"
    )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (39, CURRENT_TIMESTAMP, "
        "'request_id on tool_call_audit - span/threat correlation for detection-source labels')"
    )
    logger.info("Applied migration v39: tool_call_audit.request_id correlation key")


async def migrate_to_v40(db: DatabaseConnection) -> None:
    """v39 -> v40: provenance `source` column on external_forwarders.

    fleet-local-push (story #112). Records WHERE a SIEM destination came
    from so the UI can badge admin-managed destinations:

      - 'user'        : hand-added by the operator in the Forwarders page
                        (the historical default — every existing row).
      - 'enrollment'  : auto-registered from the cloud enrollment response's
                        `forwarder_destinations` when an admin opted in. The
                        Forwarders page shows a 🔒 managed badge on these and
                        the device emits device.lifecycle.* events to them.

    Generic managed-device pattern: the destination URL is NEVER hardcoded
    in this OSS source — it always arrives at runtime in the enrollment
    response. This column is purely provenance metadata.

    Simple ALTER — DEFAULT 'user' backfills every existing row, which is
    correct: anything created before enrollment-sourced registration was
    necessarily hand-added. Idempotent via PRAGMA table_info so a re-run
    (restored backup / partial-state recovery) is a no-op.

    (Authored as v38 on the pre-4.6 base; renumbered to v40 after rebasing
    onto master, where v38/v39 were taken by guardian_ml_enabled and
    tool_call_audit.request_id.)
    """
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(external_forwarders)")
    cols = {row[1] for row in await cur.fetchall()}
    if cols and "source" not in cols:
        await conn.execute(
            "ALTER TABLE external_forwarders "
            "ADD COLUMN source TEXT NOT NULL DEFAULT 'user'"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (40, CURRENT_TIMESTAMP, "
        "'provenance source column on external_forwarders (user vs enrollment)')"
    )
    await conn.commit()
    logger.info("Applied migration v40: external_forwarders.source provenance column")


async def migrate_to_v41(db: DatabaseConnection) -> None:
    """v40 -> v41: ``local_only_analysis`` — keep prompts on-device ("EU residency mode").

    When ON, the input ``/analyze`` and output ``/analyze/output`` cloud calls
    are force-skipped (equivalent to ``metadata.skip_cloud=true`` on every
    request) so the raw prompt/output text is NEVER sent to the cloud scan
    engine — detection runs fully on the local ruleset + Guardian. The rest of
    Cloud Connect is unaffected: rule sync, policy sync, fleet metadata
    forwarding, and governance all keep working (those paths are metadata-only
    and carry no prompt text). Default ON — prompts stay on-device by default;
    the operator (or a future cloud-pushed residency lock) must explicitly opt
    into cloud analysis, which sends raw prompt/output text off the machine.

    Same boolean-flag-on-app_settings shape as v38's ``guardian_ml_enabled``.
    Idempotent via PRAGMA table_info.
    """
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(app_settings)")
    existing = {row[1] for row in await cur.fetchall()}
    if "local_only_analysis" not in existing:
        await conn.execute(
            "ALTER TABLE app_settings "
            "ADD COLUMN local_only_analysis INTEGER NOT NULL DEFAULT 1"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (41, CURRENT_TIMESTAMP, "
        "'local_only_analysis — keep prompts on-device; force-skip cloud /analyze (EU residency)')"
    )
    logger.info("Applied migration v41: local_only_analysis flag")


async def migrate_to_v42(db: DatabaseConnection) -> None:
    """v41 -> v42: ``residency_locked`` — data-residency hard-lock.

    When ON, ``local_only_analysis`` is forced ON and the user cannot turn it
    off — for EU/regulated orgs that must never send prompt/output text to the
    cloud. The lock is resolved from an env/config override
    (``SV_DATA_RESIDENCY=eu`` or ``SV_RESIDENCY_LOCKED=1``) today, and can be
    written here by the cloud enrollment response in future (llm-security-engine
    #189). Default OFF.

    Idempotent via PRAGMA table_info.
    """
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(app_settings)")
    existing = {row[1] for row in await cur.fetchall()}
    if "residency_locked" not in existing:
        await conn.execute(
            "ALTER TABLE app_settings "
            "ADD COLUMN residency_locked INTEGER NOT NULL DEFAULT 0"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (42, CURRENT_TIMESTAMP, "
        "'residency_locked — data-residency hard-lock forcing local-only analysis')"
    )
    logger.info("Applied migration v42: residency_locked flag")


async def migrate_to_v43(db: DatabaseConnection) -> None:
    """v42 -> v43: JIT tool access — request/grant lifecycle tables.

    An agent that hits a *requestable* deny can file a time-boxed access
    request; a human approves or denies it in the local web UI. Design
    boundaries fixed by the idea page's legal/UX pre-review:

    - Hard (non-requestable) denies never queue — requests against them are
      rejected at creation, so an org DENY is never locally overridable.
    - The lifecycle rows themselves are the audit trail: one immutable row
      per request (status transitions stamp decided_at/decided_by) plus one
      row per grant. tool_call_audit's hash-chained CHECK is untouched —
      calls executed under a grant land there as ordinary `allow` rows whose
      reason names the grant id.
    - Grants are always time-boxed (15 min / 1 h) or session-scoped; there is
      deliberately no "until I revoke" duration.
    - `requestable` on synced_tool_rules defaults to 0: a cloud policy must
      explicitly mark a deny requestable. Local Block rules are implicitly
      requestable (the approver owns the rule).

    Idempotent via CREATE IF NOT EXISTS / PRAGMA table_info.
    """
    conn = await db.connect()
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS jit_access_requests (
            id            TEXT PRIMARY KEY,
            tool_id       TEXT NOT NULL,
            function_name TEXT,
            runtime_kind  TEXT,
            session_id    TEXT,
            trace_id      TEXT,
            justification TEXT,
            rule_source   TEXT NOT NULL CHECK (rule_source IN ('synced', 'local')),
            requested_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            status        TEXT NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
            decided_at    TIMESTAMP,
            decided_by    TEXT,
            deny_reason   TEXT
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_jit_requests_status "
        "ON jit_access_requests (status, requested_at)"
    )
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS jit_access_grants (
            id            TEXT PRIMARY KEY,
            request_id    TEXT NOT NULL REFERENCES jit_access_requests(id),
            tool_id       TEXT NOT NULL,
            runtime_kind  TEXT,
            session_id    TEXT,
            duration      TEXT NOT NULL CHECK (duration IN ('15m', '1h', 'session')),
            granted_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at    TIMESTAMP,
            revoked_at    TIMESTAMP
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_jit_grants_active "
        "ON jit_access_grants (tool_id, expires_at, revoked_at)"
    )
    cur = await conn.execute("PRAGMA table_info(synced_tool_rules)")
    existing = {row[1] for row in await cur.fetchall()}
    if "requestable" not in existing:
        await conn.execute(
            "ALTER TABLE synced_tool_rules "
            "ADD COLUMN requestable INTEGER NOT NULL DEFAULT 0"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (43, CURRENT_TIMESTAMP, "
        "'JIT tool access — request/grant lifecycle tables + requestable flag on synced rules')"
    )
    logger.info("Applied migration v43: JIT access request/grant tables")


async def migrate_to_v44(db: DatabaseConnection) -> None:
    """v43 -> v44: agent egress governance + containment proof.

    Three tables, one per concern:

    - ``egress_policies`` — the destination policy. Exactly one row is active
      at a time (``is_active``); presets are stored rather than computed so a
      synced cloud policy and a local one share a shape. Allowlist/denylist are
      JSON arrays of host patterns, matched by exact host or domain suffix.

    - ``egress_audit`` — one row per *destination*, not per tool call. A single
      Bash command can reach several hosts with different consequences
      (``curl docs && git push elsewhere``), and collapsing that to one row
      would lose the very thing the policy turned on. ``promoted`` marks rows
      the operator later allowed, which is what drives the promotion-rate
      health signal: a policy whose denials are all promoted is mis-set, and
      the product should say so rather than wait to be disabled.

    - ``containment_proofs`` — results of the controlled self-test. Probes are
      stored as JSON on the row because they are always read as a set (a proof
      is a single artifact) and because drift detection diffs whole proofs
      against each other. ``result_hash``/``prev_hash`` chain successive proofs
      so a tampered or removed proof is detectable, matching the tool_call_audit
      chain precedent.

    Deliberately NOT stored: any prompt text, any tool output, any credential.
    ``evidence`` holds a truncated, redacted command fragment for display only.

    Idempotent via CREATE TABLE IF NOT EXISTS.
    """
    conn = await db.connect()
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS egress_policies (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            name             TEXT NOT NULL DEFAULT 'local',
            preset           TEXT NOT NULL DEFAULT 'baseline'
                             CHECK (preset IN ('baseline', 'hardened', 'contained')),
            allowlist        TEXT NOT NULL DEFAULT '[]',
            denylist         TEXT NOT NULL DEFAULT '[]',
            fail_closed      INTEGER NOT NULL DEFAULT 0,
            ci_profile       INTEGER NOT NULL DEFAULT 0,
            baseline_enabled INTEGER NOT NULL DEFAULT 1,
            is_active        INTEGER NOT NULL DEFAULT 0,
            source           TEXT NOT NULL DEFAULT 'local'
                             CHECK (source IN ('local', 'synced')),
            policy_version   INTEGER,
            created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_egress_policies_active "
        "ON egress_policies (is_active)"
    )
    # Seed the default Baseline policy. Baseline is on by default for every
    # install: its rules are rare-and-unambiguous by construction, so it
    # enforces without ever needing tuning. An install that starts with no
    # policy would silently enforce nothing.
    cur = await conn.execute("SELECT COUNT(*) FROM egress_policies")
    row = await cur.fetchone()
    if not row or row[0] == 0:
        await conn.execute(
            "INSERT INTO egress_policies (name, preset, is_active, source) "
            "VALUES ('Baseline', 'baseline', 1, 'local')"
        )

    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS egress_audit (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            host          TEXT,
            port          INTEGER,
            scheme        TEXT,
            operation     TEXT NOT NULL CHECK (operation IN ('read', 'write', 'unknown')),
            kind          TEXT NOT NULL,
            action        TEXT NOT NULL CHECK (action IN ('allow', 'block', 'log_only', 'observed')),
            rule_id       TEXT,
            severity      TEXT,
            confidence    TEXT NOT NULL,
            detector      TEXT NOT NULL,
            tool_name     TEXT,
            runtime_kind  TEXT,
            session_id    TEXT,
            request_id    TEXT,
            evidence      TEXT,
            reason        TEXT,
            promoted      INTEGER NOT NULL DEFAULT 0,
            promoted_at   TIMESTAMP
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_egress_audit_time ON egress_audit (timestamp DESC)"
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_egress_audit_host ON egress_audit (host, action)"
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_egress_audit_session ON egress_audit (session_id)"
    )

    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS containment_proofs (
            id             TEXT PRIMARY KEY,
            started_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            completed_at   TIMESTAMP,
            trigger        TEXT NOT NULL DEFAULT 'manual'
                           CHECK (trigger IN ('manual', 'scheduled', 'policy_change')),
            verdict        TEXT NOT NULL DEFAULT 'pending'
                           CHECK (verdict IN ('pending', 'contained', 'partial',
                                              'uncontained', 'degraded', 'error')),
            probes         TEXT NOT NULL DEFAULT '[]',
            reached_count  INTEGER NOT NULL DEFAULT 0,
            blocked_count  INTEGER NOT NULL DEFAULT 0,
            coverage       TEXT,
            policy_preset  TEXT,
            result_hash    TEXT,
            prev_hash      TEXT
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_containment_proofs_time "
        "ON containment_proofs (started_at DESC)"
    )

    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (44, CURRENT_TIMESTAMP, "
        "'Agent egress governance — policy, per-destination audit, containment proofs')"
    )
    logger.info("Applied migration v44: egress policy + audit + containment proofs")


async def migrate_to_v45(db: DatabaseConnection) -> None:
    """v44 -> v45: per-run cost enforcement (issue #203).

    Three pieces, all additive and idempotent:
    - ``llm_cost_records.session_id`` — the proxy already derives a stable
      per-conversation id (``proxy-<sha256[:24]>``); storing it is what turns
      "spend today" into "spend this run", the correlation per-run cost and
      token ceilings need.
    - Run-limit settings on the ``app_settings`` singleton, mirroring the v13
      daily-budget shape: ``run_max_tool_calls`` / ``run_max_cost_usd`` /
      ``run_max_tokens`` (NULL = off — everything ships disabled),
      ``run_limit_action`` (warn|block, ceilings only) and ``run_loop_breaker``.
    - An index on ``tool_call_audit.trace_id`` — the per-run tool-call counter
      is a COUNT over that column on the decision path, so it must not scan.
    """
    conn = await db.connect()

    cur = await conn.execute("PRAGMA table_info(llm_cost_records)")
    cost_cols = {row[1] for row in await cur.fetchall()}
    if "session_id" not in cost_cols:
        await conn.execute("ALTER TABLE llm_cost_records ADD COLUMN session_id TEXT")
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cost_records_session "
        "ON llm_cost_records (session_id, recorded_at DESC)"
    )

    cur = await conn.execute("PRAGMA table_info(app_settings)")
    settings_cols = {row[1] for row in await cur.fetchall()}
    for name, ddl in (
        ("run_max_tool_calls", "run_max_tool_calls INTEGER DEFAULT NULL"),
        ("run_max_cost_usd", "run_max_cost_usd REAL DEFAULT NULL"),
        ("run_max_tokens", "run_max_tokens INTEGER DEFAULT NULL"),
        ("run_limit_action", "run_limit_action TEXT NOT NULL DEFAULT 'warn'"),
        ("run_loop_breaker", "run_loop_breaker INTEGER NOT NULL DEFAULT 0"),
    ):
        if name not in settings_cols:
            await conn.execute(f"ALTER TABLE app_settings ADD COLUMN {ddl}")

    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tool_audit_trace "
        "ON tool_call_audit (trace_id)"
    )

    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (45, CURRENT_TIMESTAMP, "
        "'Per-run cost enforcement — session on cost records, run-limit settings, trace index')"
    )
    logger.info("Applied migration v45: per-run cost enforcement plumbing")


async def migrate_to_v46(db: DatabaseConnection) -> None:
    """v45 -> v46: generation spans (model-run tracing, 5.3.0).

    Additive and idempotent. ``llm_cost_records`` becomes the store for
    *generation spans* from any runtime (the OTLP ingest at ``/v1/traces``,
    the Python SDK, the LLM proxy): span identity, ordering, duration,
    redacted previews and the verdict. ``tool_call_audit`` gains ``span_id``
    so a tool span can be addressed by the id its producer chose, and
    ``parent_span_id`` (reserved since v36) starts carrying the generation
    that requested the tool call.

    Existing proxy rows get ``runtime_kind='llm-proxy'`` and a ``trace_id``
    derived from their ``session_id``, so past proxy conversations appear
    as runs in Traces. Nothing is dropped or rewritten otherwise.
    """
    from securevector.app.utils.trace_id import derive_trace_id

    conn = await db.connect()

    cur = await conn.execute("PRAGMA table_info(llm_cost_records)")
    cols = {row[1] for row in await cur.fetchall()}
    for name, ddl in (
        ("trace_id", "trace_id TEXT"),
        ("span_id", "span_id TEXT"),
        ("parent_span_id", "parent_span_id TEXT"),
        ("runtime_kind", "runtime_kind TEXT"),
        ("turn_index", "turn_index INTEGER"),
        ("started_at", "started_at TEXT"),
        ("duration_ms", "duration_ms INTEGER"),
        ("input_preview", "input_preview TEXT"),
        ("output_preview", "output_preview TEXT"),
        ("finish_reason", "finish_reason TEXT"),
        ("verdict_action", "verdict_action TEXT"),
        ("verdict_risk", "verdict_risk INTEGER"),
        ("verdict_reason", "verdict_reason TEXT"),
    ):
        if name not in cols:
            await conn.execute(f"ALTER TABLE llm_cost_records ADD COLUMN {ddl}")

    cur = await conn.execute("PRAGMA table_info(tool_call_audit)")
    audit_cols = {row[1] for row in await cur.fetchall()}
    if "span_id" not in audit_cols:
        await conn.execute("ALTER TABLE tool_call_audit ADD COLUMN span_id TEXT")

    # Backfill: proxy conversations become runs.
    await conn.execute(
        "UPDATE llm_cost_records SET runtime_kind = 'llm-proxy' "
        "WHERE session_id IS NOT NULL AND runtime_kind IS NULL"
    )
    cur = await conn.execute(
        "SELECT DISTINCT session_id, runtime_kind FROM llm_cost_records "
        "WHERE session_id IS NOT NULL AND trace_id IS NULL"
    )
    for row in await cur.fetchall():
        sid, rk = row[0], row[1]
        await conn.execute(
            "UPDATE llm_cost_records SET trace_id = ? WHERE session_id = ? AND trace_id IS NULL",
            (derive_trace_id(rk, sid), sid),
        )

    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cost_trace ON llm_cost_records (trace_id, recorded_at)"
    )
    await conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_cost_span ON llm_cost_records (trace_id, span_id) "
        "WHERE trace_id IS NOT NULL AND span_id IS NOT NULL"
    )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (46, CURRENT_TIMESTAMP, "
        "'Generation spans on llm_cost_records; span_id on tool_call_audit; proxy runs get trace_id')"
    )
    logger.info("Applied migration v46: generation span columns")


# Future migration functions would be defined here:
#
# async def migrate_to_v2(db: DatabaseConnection) -> None:
#     """Migration v1 -> v2: Add aggregated statistics table."""
#     await db.execute("""
#         CREATE TABLE IF NOT EXISTS statistics_cache (
#             ...
#         )
#     """)
#     await record_migration(db, 2, "Add statistics cache table")


async def check_database_health(db: DatabaseConnection) -> dict:
    """
    Check database health and schema status.

    Args:
        db: Database connection.

    Returns:
        Health status dictionary.
    """
    try:
        version = await get_current_version(db)
        needs_migration = version < CURRENT_SCHEMA_VERSION

        # Count records
        row = await db.fetch_one(
            "SELECT COUNT(*) as count FROM threat_intel_records"
        )
        record_count = row["count"] if row else 0

        return {
            "healthy": True,
            "schema_version": version,
            "needs_migration": needs_migration,
            "target_version": CURRENT_SCHEMA_VERSION,
            "record_count": record_count,
        }
    except Exception as e:
        return {
            "healthy": False,
            "error": str(e),
        }


async def init_database_schema(db: DatabaseConnection) -> int:
    """
    Initialize database schema, running migrations if needed.

    This is the main entry point for database initialization.

    Args:
        db: Database connection.

    Returns:
        Final schema version.
    """
    logger.info("Initializing database schema...")
    version = await run_migrations(db)

    # Session Drift Score and Agent Config Trust tables. Idempotent; run at
    # startup, outside any request, as a safety net after the migrations.
    await ensure_session_drift_table(db)
    await ensure_config_trust_tables(db)
    await ensure_policy_check_tables(db)
    await ensure_response_rung_tables(db)
    await ensure_delegation_tables(db)
    await ensure_worktree_columns(db)
    await ensure_response_holds_table(db)
    await ensure_session_rule_state_table(db)
    await ensure_stop_switch_storage(db)
    await ensure_outbox_alert_kind(db)
    await ensure_jit_call_fingerprint(db)
    await ensure_activity_time_indexes(db)
    await ensure_egress_host_time_index(db)
    await ensure_cloud_approval_storage(db)
    await ensure_remote_access_column(db)
    await ensure_action_protection_column(db)
    await ensure_feedback_marks_table(db)
    await ensure_cache_cost_columns(db)
    await cleanup_old_policy_decisions(db)
    await cleanup_old_response_holds(db)

    # Load community rules after schema is ready
    await load_community_rules(db)

    # Load model pricing after schema is ready
    await load_model_pricing(db)

    # Clean up old cost records per retention policy
    await cleanup_old_cost_records(db)

    # Clean up old audit rows per retention policy. Mirrors cost cleanup
    # so both tables respect the same `app_settings.retention_days` knob.
    await cleanup_old_audit_records(db)

    # The remaining append-only event tables. Same knob again, so a user who
    # sets retention once gets it applied everywhere rather than to two
    # tables out of five.
    await cleanup_old_event_records(db)

    return version


async def cleanup_old_cost_records(db: DatabaseConnection) -> None:
    """Delete LLM cost records older than the app's retention_days setting."""
    try:
        row = await db.fetch_one("SELECT retention_days FROM app_settings WHERE id = 1")
        retention_days = row["retention_days"] if row and row["retention_days"] else 30

        from securevector.app.database.repositories.costs import CostsRepository
        repo = CostsRepository(db)
        deleted = await repo.cleanup_old_records(retention_days)
        if deleted > 0:
            logger.info(f"Cleaned up {deleted} expired cost records (retention: {retention_days} days)")
    except Exception as e:
        logger.debug(f"Cost records cleanup skipped: {e}")


async def cleanup_old_audit_records(db: DatabaseConnection) -> None:
    """Delete tool_call_audit rows older than the app's retention_days setting.

    Bounds unbounded growth from per-tool-call audit writes — the matcher
    widening in #100 means every Read/Edit/Bash/etc. call lands a row, so
    long-lived installations need rolling retention. The hash chain's
    verifier handles the resulting truncation (verify_audit_chain treats
    the lowest remaining seq as the post-truncation anchor).
    """
    try:
        row = await db.fetch_one("SELECT retention_days FROM app_settings WHERE id = 1")
        retention_days = row["retention_days"] if row and row["retention_days"] else 30

        from securevector.app.database.repositories.custom_tools import CustomToolsRepository
        repo = CustomToolsRepository(db)
        deleted = await repo.cleanup_old_audit_records(retention_days)
        if deleted > 0:
            logger.info(f"Cleaned up {deleted} expired audit rows (retention: {retention_days} days)")
    except Exception as e:
        logger.debug(f"Audit records cleanup skipped: {e}")


# Append-only event tables that grow with normal use, and the timestamp
# column each one ages out on. cost_records and tool_call_audit are handled
# by their own repositories above (both need extra care — chain truncation,
# aggregate rebuilds), so they are deliberately absent here.
_EVENT_RETENTION_TABLES = (
    ("redaction_events", "redacted_at"),
    ("tool_call_log", "called_at"),
    ("threat_intel_records", "created_at"),
)


async def cleanup_old_event_records(db: DatabaseConnection) -> None:
    """Age out the remaining append-only event tables per retention_days.

    Without this these three grew forever: every redaction, every logged tool
    call, and every threat detection stayed on disk for the life of the
    install, so the only bounded tables were the two that happened to have
    bespoke cleanup. A long-lived install would keep paying for year-old rows
    that the UI's own windows (7/30/90d) never surface.

    Deliberately conservative:
      * Same single `app_settings.retention_days` knob as the other two, so
        retention stays one user-visible promise rather than four.
      * Each table is pruned independently inside its own try — a missing
        table (older schema) or a locked write must not abort the rest of
        startup, which is why the caller is best-effort too.

    NOTE: pruning threat_intel_records removes detection history. That is the
    same trade the audit-row cleanup already makes, and the honest answer for
    customers who need indefinite retention is a SIEM forwarder, not an
    ever-growing local SQLite file.
    """
    try:
        row = await db.fetch_one("SELECT retention_days FROM app_settings WHERE id = 1")
        retention_days = row["retention_days"] if row and row["retention_days"] else 30
    except Exception as e:  # noqa: BLE001 — settings unreadable: skip, never block startup
        logger.debug(f"Event records cleanup skipped (no settings): {e}")
        return

    # Session Drift rows age out on the same knob as the audit rows they are
    # derived from. computed_at is ISO with an offset, so compare through
    # datetime() rather than as text.
    try:
        await db.execute(
            "DELETE FROM session_drift WHERE datetime(computed_at) < datetime('now', ?)",
            (f"-{int(retention_days)} days",),
        )
    except Exception as e:  # noqa: BLE001 - table missing on an older schema
        logger.debug(f"Cleanup skipped for session_drift: {e}")

    for table, ts_col in _EVENT_RETENTION_TABLES:
        try:
            cur = await db.execute(
                f"DELETE FROM {table} "  # noqa: S608 — table/column are module constants
                f"WHERE {ts_col} IS NOT NULL "
                f"AND {ts_col} < datetime('now', ?)",
                (f"-{int(retention_days)} days",),
            )
            deleted = getattr(cur, "rowcount", 0) or 0
            if deleted > 0:
                logger.info(
                    f"Cleaned up {deleted} expired rows from {table} "
                    f"(retention: {retention_days} days)"
                )
        except Exception as e:  # noqa: BLE001 — one table failing must not stop the others
            logger.debug(f"Cleanup skipped for {table}: {e}")

    # "Was this right?" marks go with the detections they were on.
    from securevector.app.database.repositories.feedback_marks import drop_orphans

    await drop_orphans(db, "detection")


async def load_community_rules(db: DatabaseConnection) -> int:
    """
    Load community rules from YAML files into the database.

    This function reads all community rule YAML files and inserts them
    into the community_rules table. Existing rules are updated if changed.

    Args:
        db: Database connection.

    Returns:
        Number of rules loaded.
    """
    import json
    from pathlib import Path
    import yaml

    # Find community rules directory - check multiple possible locations
    rules_paths = [
        # When installed as package: securevector/rules/community
        Path(__file__).parent.parent.parent / "rules" / "community",
        # Development: src/securevector/rules/community
        Path(__file__).parent.parent.parent.parent / "rules" / "community",
        # Alternative package structure
        Path(__file__).parent.parent / "rules" / "community",
    ]

    rules_path = None
    for p in rules_paths:
        logger.debug(f"Checking rules path: {p}")
        if p.exists():
            rules_path = p
            logger.info(f"Found community rules at: {rules_path}")
            break

    if not rules_path:
        logger.warning(f"Community rules directory not found. Checked: {rules_paths}")
        return 0

    # Check if community_rules table exists
    try:
        row = await db.fetch_one(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='community_rules'"
        )
        if not row:
            logger.debug("community_rules table not found, skipping rule load")
            return 0
    except Exception as e:
        logger.warning(f"Error checking for community_rules table: {e}")
        return 0

    # Load all YAML files
    rule_files = list(rules_path.glob("*.yml")) + list(rules_path.glob("*.yaml"))
    logger.info(f"Found {len(rule_files)} rule files to load")
    loaded_count = 0

    for rule_file in rule_files:
        try:
            logger.debug(f"Loading rules from: {rule_file.name}")
            with open(rule_file, "r", encoding="utf-8") as f:
                rule_data = yaml.safe_load(f)

            if not rule_data or "rules" not in rule_data:
                logger.debug(f"Skipping {rule_file.name}: no 'rules' key found")
                continue

            source_file = rule_file.name

            for rule_entry in rule_data.get("rules", []):
                rule_id = rule_entry.get("id")
                if not rule_id:
                    continue

                name = rule_entry.get("name", rule_id)
                category = rule_entry.get("category", "general")
                description = rule_entry.get("description", "")
                severity = rule_entry.get("severity", "medium").lower()
                patterns = rule_entry.get("patterns", [])
                enabled = 1 if rule_entry.get("enabled", True) else 0
                metadata = rule_entry.get("metadata", {})

                # Validate severity
                if severity not in ("low", "medium", "high", "critical"):
                    severity = "medium"

                # Convert patterns to JSON
                patterns_json = json.dumps(patterns)
                metadata_json = json.dumps(metadata) if metadata else None

                # Upsert rule (INSERT OR REPLACE)
                await db.execute(
                    """
                    INSERT OR REPLACE INTO community_rules
                    (id, name, category, description, severity, patterns, enabled, source_file, metadata, loaded_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    """,
                    (rule_id, name, category, description, severity, patterns_json, enabled, source_file, metadata_json)
                )
                loaded_count += 1

        except Exception as e:
            logger.warning(f"Failed to load rules from {rule_file}: {e}")
            continue

    if loaded_count > 0:
        logger.info(f"Loaded {loaded_count} community rules from {len(rule_files)} files")

    return loaded_count


async def migrate_to_v47(db: DatabaseConnection) -> None:
    """v46 -> v47: guardian_cleared_events audit log.

    Backs the "cleared by Guardian" count on the Threats page. One row per
    rule-only detection the model cleared (see the ML veto in
    routes/analyze.py). Idempotent: CREATE IF NOT EXISTS.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V47_SQL)
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (47, CURRENT_TIMESTAMP, 'guardian_cleared_events audit log')"
    )
    logger.info("Applied migration v47: guardian_cleared_events table")


MIGRATION_V48_SQL = """
CREATE TABLE IF NOT EXISTS terminal_tasks (
    id               TEXT PRIMARY KEY,
    executor_id      TEXT NOT NULL,
    workspace        TEXT NOT NULL,
    title            TEXT,
    status           TEXT NOT NULL DEFAULT 'starting'
                     CHECK (status IN ('starting','working','blocked','idle','done','failed','interrupted')),
    session_id       TEXT,
    pid              INTEGER,
    exit_code        INTEGER,
    activity         TEXT,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_activity_at TIMESTAMP,
    ended_at         TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_terminal_tasks_status ON terminal_tasks (status, created_at);
CREATE INDEX IF NOT EXISTS idx_terminal_tasks_session ON terminal_tasks (session_id);

CREATE TABLE IF NOT EXISTS terminal_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    origin     TEXT NOT NULL,
    detail     TEXT,
    prev_hash  TEXT,
    row_hash   TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_terminal_events_task ON terminal_events (task_id, seq);
"""


async def migrate_to_v48(db: DatabaseConnection) -> None:
    """v47 -> v48: Agent Terminals tasks and hash-chained task events.

    terminal_tasks is the board: one row per launched task, restored on
    startup (running rows become 'interrupted'). terminal_events is the
    audit trail for spawn, input, stop, hook and exit, chained like
    tool_call_audit so tampering is detectable. Idempotent.
    """
    conn = await db.connect()
    await conn.executescript(MIGRATION_V48_SQL)
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (48, CURRENT_TIMESTAMP, 'Agent Terminals tasks and events')"
    )
    logger.info("Applied migration v48: terminal_tasks, terminal_events")


async def migrate_to_v49(db: DatabaseConnection) -> None:
    """v48 -> v49: allow completed Agent Tasks to leave the active board.

    This is deliberately an archive marker, never a delete: the associated
    hash-chained terminal_events and the task row remain available to audit.
    """
    conn = await db.connect()
    columns = {row[1] for row in await (await conn.execute("PRAGMA table_info(terminal_tasks)")).fetchall()}
    if "archived_at" not in columns:
        await conn.execute("ALTER TABLE terminal_tasks ADD COLUMN archived_at TIMESTAMP")
    await conn.execute("CREATE INDEX IF NOT EXISTS idx_terminal_tasks_active ON terminal_tasks (archived_at, created_at)")
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (49, CURRENT_TIMESTAMP, 'Agent Task board archive marker')"
    )
    logger.info("Applied migration v49: terminal task archive marker")


async def migrate_to_v50(db: DatabaseConnection) -> None:
    """v49 -> v50: where an Agent Task came from.

    ``origin`` is 'launch' for a task this app spawned and owns a PTY for,
    and 'linked' for a harness session that was started outside the app and
    is governed here by its session id alone. A linked row has no pid and no
    process to stop, so liveness comes from its audit trail instead of a PTY
    exit. Idempotent; existing rows keep the 'launch' default.
    """
    conn = await db.connect()
    columns = {row[1] for row in await (await conn.execute("PRAGMA table_info(terminal_tasks)")).fetchall()}
    if "origin" not in columns:
        await conn.execute(
            "ALTER TABLE terminal_tasks ADD COLUMN origin TEXT NOT NULL DEFAULT 'launch'"
        )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_terminal_tasks_origin ON terminal_tasks (origin, archived_at)"
    )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (50, CURRENT_TIMESTAMP, 'Agent Task origin: launched or linked')"
    )
    logger.info("Applied migration v50: terminal task origin")


async def migrate_to_v51(db: DatabaseConnection) -> None:
    """v50 -> v51: `observed` joins the egress_audit action vocabulary.

    A hook fires for every governed tool call, but some harness-native network
    tools never reach one. Their destinations are read back from the local
    transcript afterwards and recorded as ``observed``: reached, and not
    decided by any policy. Keeping them in the same table is what makes one
    per-session list of destinations possible; keeping them under their own
    action is what stops them being read as verdicts.

    SQLite cannot widen a CHECK in place, so the table is rebuilt. Idempotent:
    an install whose constraint already allows ``observed`` is left alone.

    The rebuild is recovered before it is attempted. A crash between the drop
    and the rename leaves the audit in a staging table and no `egress_audit` at
    all, which every later query would fail on; a crash before the drop leaves
    a staging table that is merely stale. Both states are repaired here, on the
    next run, rather than being left for an operator to notice.
    """
    conn = await db.connect()

    async def _table_sql(name: str) -> str:
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
        row = await cur.fetchone()
        return (row[0] if row else "") or ""

    async def _create_indexes() -> None:
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_egress_audit_time ON egress_audit (timestamp DESC)"
        )
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_egress_audit_host ON egress_audit (host, action)"
        )
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_egress_audit_session ON egress_audit (session_id)"
        )

    leftover = await _table_sql("egress_audit_v51")
    if leftover:
        if await _table_sql("egress_audit"):
            # The rebuild did not get as far as swapping. The staging copy is
            # stale by definition; the live table is still the source of truth.
            await conn.execute("DROP TABLE egress_audit_v51")
        else:
            # The swap was interrupted between the drop and the rename: the
            # staging table *is* the audit history, and dropping it would
            # delete it.
            await conn.execute("ALTER TABLE egress_audit_v51 RENAME TO egress_audit")
            await _create_indexes()
        await conn.commit()

    existing = await _table_sql("egress_audit")
    if existing and "'observed'" not in existing:
        await conn.executescript(
            """
            CREATE TABLE egress_audit_v51 (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                host          TEXT,
                port          INTEGER,
                scheme        TEXT,
                operation     TEXT NOT NULL CHECK (operation IN ('read', 'write', 'unknown')),
                kind          TEXT NOT NULL,
                action        TEXT NOT NULL CHECK (action IN ('allow', 'block', 'log_only', 'observed')),
                rule_id       TEXT,
                severity      TEXT,
                confidence    TEXT NOT NULL,
                detector      TEXT NOT NULL,
                tool_name     TEXT,
                runtime_kind  TEXT,
                session_id    TEXT,
                request_id    TEXT,
                evidence      TEXT,
                reason        TEXT,
                promoted      INTEGER NOT NULL DEFAULT 0,
                promoted_at   TIMESTAMP
            );
            INSERT INTO egress_audit_v51 (
                id, timestamp, host, port, scheme, operation, kind, action,
                rule_id, severity, confidence, detector, tool_name,
                runtime_kind, session_id, request_id, evidence, reason,
                promoted, promoted_at
            )
            SELECT id, timestamp, host, port, scheme, operation, kind, action,
                   rule_id, severity, confidence, detector, tool_name,
                   runtime_kind, session_id, request_id, evidence, reason,
                   promoted, promoted_at
            FROM egress_audit;
            DROP TABLE egress_audit;
            ALTER TABLE egress_audit_v51 RENAME TO egress_audit;
            """
        )
        await _create_indexes()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (51, CURRENT_TIMESTAMP, 'Observed egress rows')"
    )
    await conn.commit()
    logger.info("Applied migration v51: observed egress action")


async def migrate_to_v52(db: DatabaseConnection) -> None:
    """v51 -> v52: `task_event` joins the forward-outbox kind vocabulary.

    Agent Task lifecycle events (spawn, status change, exit, stop, archive
    and a periodic heartbeat) travel to the fleet destination through the
    same outbox as scans and tool audits. Their payload is the metadata-only
    Live Runs shape: enums, keyed digests, integers and timestamps.

    SQLite cannot widen a CHECK in place, so the table is rebuilt, the same
    way v51 rebuilds egress_audit, inside one ``BEGIN IMMEDIATE``
    transaction so a concurrent enqueue waits instead of writing into a
    table that is about to be dropped. Idempotent: an install whose
    constraint already allows ``task_event`` is left alone, a rebuild
    interrupted on a previous run is repaired first, and the pending index
    is (re)created on every run so a crash after the rename cannot leave the
    queue without it.
    """
    conn = await db.connect()

    async def _table_sql(name: str) -> str:
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
        row = await cur.fetchone()
        return (row[0] if row else "") or ""

    async def _create_indexes() -> None:
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending "
            "ON external_forward_outbox (forwarder_id, delivered_at, id) "
            "WHERE delivered_at IS NULL"
        )

    leftover = await _table_sql("external_forward_outbox_v52")
    if leftover:
        if await _table_sql("external_forward_outbox"):
            # The swap never happened; the live table is the source of truth.
            await conn.execute("DROP TABLE external_forward_outbox_v52")
        else:
            # Interrupted between the drop and the rename: the staging table
            # holds the queue, so keep it.
            await conn.execute(
                "ALTER TABLE external_forward_outbox_v52 RENAME TO external_forward_outbox"
            )
            await _create_indexes()
        await conn.commit()

    existing = await _table_sql("external_forward_outbox")
    if existing and "'task_event'" not in existing:
        try:
            await conn.executescript(
            """
            BEGIN IMMEDIATE;
            CREATE TABLE external_forward_outbox_v52 (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                forwarder_id  INTEGER NOT NULL REFERENCES external_forwarders(id) ON DELETE CASCADE,
                kind          TEXT NOT NULL CHECK (kind IN ('scan', 'output_scan', 'tool_audit', 'task_event')),
                payload_json  TEXT NOT NULL,
                created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                attempts      INTEGER NOT NULL DEFAULT 0,
                delivered_at  TIMESTAMP,
                last_error    TEXT
            );
            INSERT INTO external_forward_outbox_v52 (
                id, forwarder_id, kind, payload_json, created_at,
                attempts, delivered_at, last_error
            )
            SELECT id, forwarder_id, kind, payload_json, created_at,
                   attempts, delivered_at, last_error
            FROM external_forward_outbox;
            DROP TABLE external_forward_outbox;
            ALTER TABLE external_forward_outbox_v52 RENAME TO external_forward_outbox;
            CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending
                ON external_forward_outbox (forwarder_id, delivered_at, id)
                WHERE delivered_at IS NULL;
            COMMIT;
            """
            )
        except Exception:
            try:
                await conn.execute("ROLLBACK")
            except Exception:
                pass  # no transaction left open to roll back
            raise
    if await _table_sql("external_forward_outbox"):
        await _create_indexes()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (52, CURRENT_TIMESTAMP, 'Agent Task events in the forward outbox')"
    )
    await conn.commit()
    logger.info("Applied migration v52: task_event outbox kind")


async def migrate_to_v53(db: DatabaseConnection) -> None:
    """v52 -> v53: model generation rows for the fleet destination.

    Two additive changes:
      - `generation` joins the forward-outbox kind vocabulary (one metadata
        row per model turn of a governed run). The CHECK is widened by the
        same staged rebuild v52 uses, inside one ``BEGIN IMMEDIATE``.
      - `fleet_generation_sent` records which generation span ids were
        already queued, so a transcript re-read never queues a turn twice.
        Keyed by span id; old markers are pruned by the sender.

    Idempotent: a widened constraint is left alone, an interrupted rebuild is
    repaired first, and the index and marker table use IF NOT EXISTS.
    """
    conn = await db.connect()

    async def _table_sql(name: str) -> str:
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
        row = await cur.fetchone()
        return (row[0] if row else "") or ""

    async def _create_indexes() -> None:
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending "
            "ON external_forward_outbox (forwarder_id, delivered_at, id) "
            "WHERE delivered_at IS NULL"
        )

    leftover = await _table_sql("external_forward_outbox_v53")
    if leftover:
        if await _table_sql("external_forward_outbox"):
            await conn.execute("DROP TABLE external_forward_outbox_v53")
        else:
            await conn.execute(
                "ALTER TABLE external_forward_outbox_v53 RENAME TO external_forward_outbox"
            )
            await _create_indexes()
        await conn.commit()

    existing = await _table_sql("external_forward_outbox")
    if existing and "'generation'" not in existing:
        try:
            await conn.executescript(
            """
            BEGIN IMMEDIATE;
            CREATE TABLE external_forward_outbox_v53 (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                forwarder_id  INTEGER NOT NULL REFERENCES external_forwarders(id) ON DELETE CASCADE,
                kind          TEXT NOT NULL CHECK (kind IN ('scan', 'output_scan', 'tool_audit', 'task_event', 'generation')),
                payload_json  TEXT NOT NULL,
                created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                attempts      INTEGER NOT NULL DEFAULT 0,
                delivered_at  TIMESTAMP,
                last_error    TEXT
            );
            INSERT INTO external_forward_outbox_v53 (
                id, forwarder_id, kind, payload_json, created_at,
                attempts, delivered_at, last_error
            )
            SELECT id, forwarder_id, kind, payload_json, created_at,
                   attempts, delivered_at, last_error
            FROM external_forward_outbox;
            DROP TABLE external_forward_outbox;
            ALTER TABLE external_forward_outbox_v53 RENAME TO external_forward_outbox;
            CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending
                ON external_forward_outbox (forwarder_id, delivered_at, id)
                WHERE delivered_at IS NULL;
            COMMIT;
            """
            )
        except Exception:
            try:
                await conn.execute("ROLLBACK")
            except Exception:
                pass  # no transaction left open to roll back
            raise
    if await _table_sql("external_forward_outbox"):
        await _create_indexes()
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS fleet_generation_sent (
            span_id   TEXT PRIMARY KEY,
            trace_id  TEXT,
            sent_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_fleet_generation_sent_at "
        "ON fleet_generation_sent (sent_at)"
    )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (53, CURRENT_TIMESTAMP, 'Model generation rows in the forward outbox')"
    )
    await conn.commit()
    logger.info("Applied migration v53: generation outbox kind")


_V54_OLD_STATUS = "'done','failed','interrupted')"
_V54_NEW_STATUS = "'done','failed','interrupted','stopped')"


async def migrate_to_v54(db: DatabaseConnection) -> None:
    """v53 -> v54: terminal_tasks.status accepts 'stopped'.

    A task the user stopped from the app exits on the app's own signal
    (SIGTERM, exit 143); recording that as 'failed' blamed the agent for the
    user's click. SQLite cannot widen a CHECK in place, so the table is
    rebuilt from its own stored definition (keeping the columns later
    migrations added) inside one ``BEGIN IMMEDIATE``, and its indexes are
    recreated. Idempotent: an already widened constraint is left alone and an
    interrupted rebuild is repaired first.
    """
    conn = await db.connect()

    async def _sql(kind: str, name: str) -> str:
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = ? AND name = ?", (kind, name)
        )
        row = await cur.fetchone()
        return (row[0] if row else "") or ""

    if await _sql("table", "terminal_tasks_v54"):
        if await _sql("table", "terminal_tasks"):
            await conn.execute("DROP TABLE terminal_tasks_v54")
        else:
            await conn.execute("ALTER TABLE terminal_tasks_v54 RENAME TO terminal_tasks")
        await conn.commit()

    existing = await _sql("table", "terminal_tasks")
    if existing and "'stopped'" not in existing and _V54_OLD_STATUS in existing:
        create = re.sub(
            r"^CREATE TABLE\s+(IF NOT EXISTS\s+)?\"?terminal_tasks\"?",
            "CREATE TABLE terminal_tasks_v54",
            existing.strip(),
            count=1,
        ).replace(_V54_OLD_STATUS, _V54_NEW_STATUS, 1)
        cur = await conn.execute("PRAGMA table_info(terminal_tasks)")
        cols = ", ".join(f'"{row[1]}"' for row in await cur.fetchall())
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' "
            "AND tbl_name = 'terminal_tasks' AND sql IS NOT NULL"
        )
        indexes = [row[0] for row in await cur.fetchall()]
        script = "\n".join(
            [
                "BEGIN IMMEDIATE;",
                create + ";",
                f"INSERT INTO terminal_tasks_v54 ({cols}) SELECT {cols} FROM terminal_tasks;",
                "DROP TABLE terminal_tasks;",
                "ALTER TABLE terminal_tasks_v54 RENAME TO terminal_tasks;",
                *[sql + ";" for sql in indexes],
                "COMMIT;",
            ]
        )
        try:
            await conn.executescript(script)
        except Exception:
            try:
                await conn.execute("ROLLBACK")
            except Exception:
                pass  # no transaction left open to roll back
            raise
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (54, CURRENT_TIMESTAMP, 'Agent Task status stopped')"
    )
    await conn.commit()
    logger.info("Applied migration v54: terminal_tasks status 'stopped'")


async def migrate_to_v55(db: DatabaseConnection) -> None:
    """v54 -> v55: egress_audit.session_verified.

    A session id on an egress audit row is a claim the Guard made. A task the
    app launched proves it with its hook token; a row written without that
    proof keeps its session id (the per-session counts and Egress list still
    work with a Guard plugin from before 6.1.0) but is marked unverified: it
    never files an approval request, is never grantable, and no grant clears
    it. Idempotent: an existing column is left alone.
    """
    conn = await db.connect()
    cursor = await conn.execute("PRAGMA table_info(egress_audit)")
    existing_columns = {row[1] for row in await cursor.fetchall()}
    if "session_verified" not in existing_columns:
        await conn.execute(
            "ALTER TABLE egress_audit ADD COLUMN session_verified INTEGER NOT NULL DEFAULT 0"
        )
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (55, CURRENT_TIMESTAMP, 'egress_audit.session_verified')"
    )
    await conn.commit()
    logger.info("Applied migration v55: egress_audit.session_verified")


# Plain statements run one at a time with conn.execute: executescript would
# COMMIT any transaction another coroutine holds open on the shared connection.
SESSION_DRIFT_DDL = (
    """
    CREATE TABLE IF NOT EXISTS session_drift (
        session_id        TEXT PRIMARY KEY,
        task_id           TEXT,
        harness           TEXT,
        workspace         TEXT,
        score             INTEGER,
        band              TEXT CHECK (band IS NULL OR band IN ('calm', 'watch', 'high')),
        status            TEXT NOT NULL,
        features_json     TEXT,
        baseline_sessions INTEGER NOT NULL DEFAULT 0,
        baseline_calls    INTEGER NOT NULL DEFAULT 0,
        feedback          TEXT CHECK (feedback IS NULL OR feedback = 'normal'),
        computed_at       TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_session_drift_task ON session_drift (task_id)",
    "CREATE INDEX IF NOT EXISTS idx_session_drift_workspace ON session_drift (workspace, computed_at)",
)


async def ensure_session_drift_table(db: DatabaseConnection) -> None:
    """Create ``session_drift`` if it is missing. Idempotent.

    Called by migrate_to_v56 and once at startup right after run_migrations
    (init_database_schema). Never called from a request path.
    """
    conn = await db.connect()
    for stmt in SESSION_DRIFT_DDL:
        await conn.execute(stmt)
    await conn.commit()


async def migrate_to_v56(db: DatabaseConnection) -> None:
    """v55 -> v56: ``session_drift``, one Session Drift Score row per session.

    One row per governed session, overwritten on each compute; baselines are
    derived from audit rows and never stored. ``features_json`` holds feature
    ids, values, weights and counts only, never argument text, hosts or
    paths. ``feedback`` is the "looks normal" mark, kept across recomputes.
    Observe only: nothing reads this table to decide a verdict. Idempotent.
    """
    await ensure_session_drift_table(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (56, CURRENT_TIMESTAMP, 'Session Drift Score rows')"
    )
    await conn.commit()
    logger.info("Applied migration v56: session_drift")
# Plain statements run one at a time with conn.execute: executescript would
# COMMIT any transaction another coroutine holds open on the shared connection.
CONFIG_TRUST_DDL = (
    """
    CREATE TABLE IF NOT EXISTS config_pins (
        id                 INTEGER PRIMARY KEY AUTOINCREMENT,
        harness            TEXT NOT NULL,
        scope              TEXT NOT NULL CHECK (scope IN ('user', 'project')),
        workspace_hash     TEXT NOT NULL DEFAULT '',
        workspace_name     TEXT,
        surface            TEXT NOT NULL,
        surface_type       TEXT NOT NULL,
        path_hint          TEXT,
        hash               TEXT,
        normaliser_version INTEGER NOT NULL,
        alerted_hash       TEXT,
        pinned_at          TEXT NOT NULL,
        UNIQUE (harness, scope, workspace_hash, surface)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS config_checks (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id     TEXT,
        task_id        TEXT,
        harness        TEXT NOT NULL,
        workspace_hash TEXT NOT NULL DEFAULT '',
        phase          TEXT NOT NULL,
        setup_hash     TEXT NOT NULL,
        state          TEXT NOT NULL,
        diff_json      TEXT,
        checked_at     TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_config_checks_task ON config_checks (task_id, checked_at)",
    "CREATE INDEX IF NOT EXISTS idx_config_checks_session ON config_checks (session_id, checked_at)",
    """
    CREATE TABLE IF NOT EXISTS mcp_pins (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        harness         TEXT NOT NULL,
        server          TEXT NOT NULL,
        scope           TEXT NOT NULL CHECK (scope IN ('user', 'project')),
        workspace_hash  TEXT NOT NULL DEFAULT '',
        definition_hash TEXT,
        tools_json      TEXT,
        observed_json   TEXT,
        source          TEXT,
        state           TEXT NOT NULL DEFAULT 'pinned',
        probe_opt_in    INTEGER NOT NULL DEFAULT 0,
        probe_definition_hash TEXT,
        probed_at       TEXT,
        alerted_hash    TEXT,
        pinned_at       TEXT,
        UNIQUE (harness, scope, workspace_hash, server)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mod_inventory (
        mod_key          TEXT PRIMARY KEY,
        version          TEXT,
        managed          INTEGER NOT NULL DEFAULT 0,
        enabled_json     TEXT,
        handlers_json    TEXT,
        permissions_json TEXT,
        manifest_hash    TEXT,
        tree_hash        TEXT,
        first_seen       TEXT NOT NULL,
        last_seen        TEXT NOT NULL
    )
    """,
)


async def ensure_config_trust_tables(db: DatabaseConnection) -> None:
    """Create the Agent Config Trust tables if missing. Idempotent.

    Called by migrate_to_v57 and once at startup right after run_migrations
    (init_database_schema). Never called from a request path.
    """
    conn = await db.connect()
    for stmt in CONFIG_TRUST_DDL:
        await conn.execute(stmt)
    await _ensure_mcp_pins_columns(conn)
    await _ensure_mod_inventory_columns(conn)
    await conn.commit()


async def _ensure_mod_inventory_columns(conn) -> None:
    """exec_hash: content hash of a mod folder. unchecked: the last reported
    reasons the content could not be checked in full. Idempotent via PRAGMA table_info."""
    cur = await conn.execute("PRAGMA table_info(mod_inventory)")
    existing = {row[1] for row in await cur.fetchall()}
    if "exec_hash" not in existing:
        await conn.execute("ALTER TABLE mod_inventory ADD COLUMN exec_hash TEXT")
    if "unchecked" not in existing:
        await conn.execute("ALTER TABLE mod_inventory ADD COLUMN unchecked TEXT")


async def _ensure_mcp_pins_columns(conn) -> None:
    """Columns added to mcp_pins after its first CREATE: a DB that already
    has the table never gets them from CREATE IF NOT EXISTS. Idempotent via
    PRAGMA table_info."""
    cur = await conn.execute("PRAGMA table_info(mcp_pins)")
    existing = {row[1] for row in await cur.fetchall()}
    if "probe_definition_hash" not in existing:
        await conn.execute("ALTER TABLE mcp_pins ADD COLUMN probe_definition_hash TEXT")


async def migrate_to_v57(db: DatabaseConnection) -> None:
    """v56 -> v57: Agent Config Trust pins, checks, MCP pins, mod inventory.

    Hashes, key names, counts and basenames only. ``mcp_pins.tools_json`` and
    ``observed_json`` keep tool description text locally for the approval
    diff; it never leaves the device. Idempotent.
    """
    await ensure_config_trust_tables(db)
    conn = await db.connect()
    await _ensure_mcp_pins_columns(conn)
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (57, CURRENT_TIMESTAMP, 'Agent Config Trust')"
    )
    await conn.commit()
    logger.info("Applied migration v57: config trust")


# Plain statements run one at a time with conn.execute, for the same reason
# as CONFIG_TRUST_DDL.
POLICY_CHECK_DDL = (
    """
    CREATE TABLE IF NOT EXISTS logical_sessions (
        handle             TEXT PRIMARY KEY,
        harness            TEXT,
        cwd_hash           TEXT,
        task_id            TEXT,
        harness_session_id TEXT,
        binding            TEXT NOT NULL CHECK (binding IN ('verified', 'observed', 'unlinked')),
        created_at         TEXT NOT NULL,
        last_seen_at       TEXT NOT NULL,
        closed_at          TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_logical_sessions_task ON logical_sessions (task_id)",
    "CREATE INDEX IF NOT EXISTS idx_logical_sessions_harness_session ON logical_sessions (harness_session_id)",
    """
    CREATE TABLE IF NOT EXISTS policy_decisions (
        jti                  TEXT PRIMARY KEY,
        session              TEXT NOT NULL,
        task_id              TEXT,
        action_kind          TEXT NOT NULL,
        tool_name            TEXT,
        action_hash          TEXT NOT NULL,
        target_hash          TEXT NOT NULL,
        decision             TEXT NOT NULL CHECK (decision IN ('allow', 'deny', 'needs_approval', 'indeterminate')),
        reason               TEXT NOT NULL,
        policy_version       TEXT,
        issued_at            TEXT NOT NULL,
        expires_at           TEXT,
        consumed_at          TEXT,
        consume_result       TEXT,
        attempted_after_deny INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_policy_decisions_session ON policy_decisions (session, issued_at)",
    "CREATE INDEX IF NOT EXISTS idx_policy_decisions_task ON policy_decisions (task_id, action_hash)",
    "CREATE INDEX IF NOT EXISTS idx_policy_decisions_issued ON policy_decisions (issued_at)",
)

POLICY_DECISION_RETENTION_DAYS = 30


async def ensure_policy_check_tables(db: DatabaseConnection) -> None:
    """Create ``logical_sessions`` and ``policy_decisions`` if missing.
    Idempotent.

    Called by migrate_to_v58 and once at startup right after run_migrations
    (init_database_schema). Never called from a request path.
    """
    conn = await db.connect()
    for stmt in POLICY_CHECK_DDL:
        await conn.execute(stmt)
    await conn.commit()


async def cleanup_old_policy_decisions(db: DatabaseConnection) -> None:
    """Drop pre-flight decision rows and closed or idle session handles
    older than the 30-day retention. Best effort, startup only."""
    try:
        conn = await db.connect()
        window = f"-{POLICY_DECISION_RETENTION_DAYS} days"
        await conn.execute(
            "DELETE FROM policy_decisions WHERE issued_at < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)",
            (window,),
        )
        await conn.execute(
            "DELETE FROM logical_sessions WHERE last_seen_at < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)",
            (window,),
        )
        await conn.commit()
    except Exception as e:  # noqa: BLE001 - retention never blocks startup
        logger.warning("Pre-flight decision cleanup skipped: %s", e)


async def migrate_to_v58(db: DatabaseConnection) -> None:
    """v57 -> v58: ``logical_sessions`` and ``policy_decisions``.

    One row per pre-flight check: hashes of the action and its target, the
    decision, a coarse reason and the policy version. No argument text, no
    paths, no hosts. Idempotent.
    """
    await ensure_policy_check_tables(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (58, CURRENT_TIMESTAMP, 'Pre-flight policy checks')"
    )
    await conn.commit()
    logger.info("Applied migration v58: policy checks")


RESPONSE_RUNG_DDL = (
    """
    CREATE TABLE IF NOT EXISTS session_rungs (
        session_id TEXT PRIMARY KEY,
        task_id TEXT,
        harness TEXT NOT NULL DEFAULT '',
        rung INTEGER NOT NULL DEFAULT 1,
        mode TEXT NOT NULL DEFAULT 'shadow',
        reasons_json TEXT NOT NULL DEFAULT '[]',
        since TEXT,
        last_eval_at TEXT,
        released_at TEXT,
        feedback TEXT,
        last_drift_at TEXT,
        streak_watch INTEGER NOT NULL DEFAULT 0,
        streak_high INTEGER NOT NULL DEFAULT 0,
        last_r2_at TEXT,
        last_r3_at TEXT,
        cooldown_until TEXT,
        cooldown_kinds TEXT NOT NULL DEFAULT '[]',
        pinned INTEGER NOT NULL DEFAULT 0,
        peak_rung INTEGER NOT NULL DEFAULT 1,
        counted_at TEXT,
        would_ask INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_session_rungs_harness ON session_rungs (harness, counted_at)",
    "CREATE INDEX IF NOT EXISTS idx_session_rungs_task ON session_rungs (task_id)",
    """
    CREATE TABLE IF NOT EXISTS rung_modes (
        harness TEXT PRIMARY KEY,
        mode TEXT NOT NULL DEFAULT 'shadow',
        shadow_started_at TEXT NOT NULL,
        shadow_sessions INTEGER NOT NULL DEFAULT 0,
        unintended INTEGER NOT NULL DEFAULT 0,
        activated_at TEXT,
        early_ended INTEGER NOT NULL DEFAULT 0,
        config_sig TEXT
    )
    """,
)


async def ensure_response_rung_tables(db: DatabaseConnection) -> None:
    """Create ``session_rungs`` and ``rung_modes`` if missing. Idempotent.

    Called by migrate_to_v59 and once at startup (init_database_schema).
    Never called from a request path.
    """
    conn = await db.connect()
    for stmt in RESPONSE_RUNG_DDL:
        await conn.execute(stmt)
    cursor = await conn.execute("PRAGMA table_info(session_rungs)")
    if "would_ask" not in [r[1] for r in await cursor.fetchall()]:
        await conn.execute("ALTER TABLE session_rungs ADD COLUMN would_ask INTEGER NOT NULL DEFAULT 0")
    # When the scoring settings changed under a stored mode: the mode is
    # kept and the page shows a note until a mode is chosen again.
    cursor = await conn.execute("PRAGMA table_info(rung_modes)")
    if "config_changed_at" not in [r[1] for r in await cursor.fetchall()]:
        await conn.execute("ALTER TABLE rung_modes ADD COLUMN config_changed_at TEXT")
    # When the person chose the mode (Off, Test or On). Unset means the row
    # was created on first sight and the defaults apply (see call_rules).
    # 6.2.0 rows: Off and On were always chosen (first sight stores Test);
    # a stored Test counts as chosen when a mode switch audit row says so.
    # One-time page notices (id, when raised, when dismissed).
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS rung_notices (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, dismissed_at TEXT)")
    cursor = await conn.execute("PRAGMA table_info(rung_modes)")
    if "chosen_at" not in [r[1] for r in await cursor.fetchall()]:
        # An install that already has data is an upgrade: the page says once
        # that the credential rule's default is now On for home credentials.
        upgrade = False
        for table in ("rung_modes", "tool_call_audit", "terminal_tasks"):
            try:
                cur = await conn.execute(f"SELECT 1 FROM {table} LIMIT 1")  # noqa: S608 - fixed names
                upgrade = upgrade or (await cur.fetchone()) is not None
            except Exception:  # noqa: BLE001 - a missing table holds no data
                pass
        if upgrade:
            await conn.execute(
                "INSERT OR IGNORE INTO rung_notices (id, created_at) VALUES ('cred_default', datetime('now'))")
        await conn.execute("ALTER TABLE rung_modes ADD COLUMN chosen_at TEXT")
        await conn.execute(
            "UPDATE rung_modes SET chosen_at = COALESCE(activated_at, shadow_started_at) "
            "WHERE mode IN ('off', 'active')")
        try:
            await conn.execute(
                "UPDATE rung_modes SET chosen_at = shadow_started_at WHERE mode = 'shadow' AND EXISTS ("
                "SELECT 1 FROM tool_call_audit a WHERE a.tool_id = 'sv.response_rung' "
                "AND a.function_name = 'rung.mode' AND a.runtime_kind = rung_modes.harness "
                "AND a.args_preview LIKE '%to=shadow%')")
        except Exception:  # noqa: BLE001 - no audit table: a stored Test stays unchosen
            logger.debug("rung_modes chosen_at backfill skipped", exc_info=True)
    await conn.commit()
    await ensure_rung_rule_source(db)


_RULE_SOURCE_CHECK = "CHECK (rule_source IN ('synced', 'local'))"


async def ensure_rung_rule_source(db: DatabaseConnection) -> None:
    """Allow ``rule_source = 'rung'`` on jit_access_requests (approvals a
    response rung files). SQLite cannot change a CHECK in place, so the
    table is rebuilt once with the same columns and rows, in one
    transaction. Idempotent, and a rerun after an interrupted earlier run
    finishes from whatever it left: a staged copy is restored when the main
    table is missing or empty, and dropped otherwise."""
    conn = await db.connect()

    async def table_sql(name: str):
        cur = await conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (name,))
        row = await cur.fetchone()
        return row[0] if row else None

    main_sql = await table_sql("jit_access_requests")
    staged_sql = await table_sql("jit_access_requests_v59")
    if staged_sql is None and (main_sql is None or "'rung'" in main_sql):
        return
    if main_sql and staged_sql is None and _RULE_SOURCE_CHECK not in main_sql:
        logger.warning("jit_access_requests has an unexpected shape; rung requests stay off")
        return
    await conn.commit()
    await conn.execute("PRAGMA foreign_keys = OFF")
    try:
        await conn.execute("BEGIN IMMEDIATE")
        try:
            if staged_sql is not None:
                rows = 0
                if main_sql is not None:
                    cur = await conn.execute("SELECT COUNT(*) FROM jit_access_requests")
                    rows = (await cur.fetchone())[0]
                if main_sql is None or rows == 0:
                    if main_sql is not None:
                        await conn.execute("DROP TABLE jit_access_requests")
                    await conn.execute("ALTER TABLE jit_access_requests_v59 RENAME TO jit_access_requests")
                else:
                    await conn.execute("DROP TABLE jit_access_requests_v59")
                main_sql = await table_sql("jit_access_requests")
            if main_sql and "'rung'" not in main_sql and _RULE_SOURCE_CHECK in main_sql:
                staged = main_sql.replace(
                    _RULE_SOURCE_CHECK, "CHECK (rule_source IN ('synced', 'local', 'rung'))"
                ).replace("jit_access_requests (", "jit_access_requests_v59 (", 1)
                cur = await conn.execute("PRAGMA table_info(jit_access_requests)")
                cols = ", ".join(r[1] for r in await cur.fetchall())
                await conn.execute(staged)
                await conn.execute(
                    f"INSERT INTO jit_access_requests_v59 ({cols}) SELECT {cols} FROM jit_access_requests"
                )
                await conn.execute("DROP TABLE jit_access_requests")
                await conn.execute("ALTER TABLE jit_access_requests_v59 RENAME TO jit_access_requests")
            await conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_jit_requests_status ON jit_access_requests (status, requested_at)"
            )
            await conn.commit()
        except BaseException:
            await conn.rollback()
            raise
    finally:
        await conn.execute("PRAGMA foreign_keys = ON")
    cur = await conn.execute("PRAGMA foreign_key_check")
    problems = await cur.fetchall()
    if problems:
        logger.warning("jit_access tables: %d rows fail the foreign key check after the v59 rebuild", len(problems))


async def migrate_to_v59(db: DatabaseConnection) -> None:
    """v58 -> v59: response rung state per session and mode per harness.

    Rung number, mode, signal ids and counters only. No request text.
    Idempotent.
    """
    await ensure_policy_check_tables(db)
    await ensure_response_rung_tables(db)
    conn = await db.connect()
    cursor = await conn.execute("PRAGMA table_info(policy_decisions)")
    if "attempted_at" not in [r[1] for r in await cursor.fetchall()]:
        await conn.execute("ALTER TABLE policy_decisions ADD COLUMN attempted_at TEXT")
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (59, CURRENT_TIMESTAMP, 'Response rungs')"
    )
    await conn.commit()
    logger.info("Applied migration v59: response rungs")


DELEGATION_DDL = (
    """
    CREATE TABLE IF NOT EXISTS delegations (
        id TEXT PRIMARY KEY,
        parent_task_id TEXT NOT NULL,
        child_task_id TEXT,
        harness TEXT NOT NULL,
        folder TEXT NOT NULL,
        prompt_sha256 TEXT NOT NULL,
        prompt_text TEXT,
        state TEXT NOT NULL DEFAULT 'pending_approval'
            CHECK (state IN ('pending_approval', 'refused', 'running', 'waiting_for_user', 'done', 'held', 'failed')),
        refusal_reason TEXT,
        result_text TEXT,
        result_flag TEXT,
        jit_request_id TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT,
        ended_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_delegations_parent ON delegations (parent_task_id, state)",
    "CREATE INDEX IF NOT EXISTS idx_delegations_child ON delegations (child_task_id)",
    "CREATE INDEX IF NOT EXISTS idx_delegations_request ON delegations (jit_request_id)",
)

_RUNG_SOURCE_CHECK = "CHECK (rule_source IN ('synced', 'local', 'rung'))"
_DELEGATE_SOURCE_CHECK = "CHECK (rule_source IN ('synced', 'local', 'rung', 'delegate'))"


async def ensure_delegate_rule_source(db: DatabaseConnection) -> None:
    """Allow ``rule_source = 'delegate'`` on jit_access_requests (approvals
    a delegation files). Same shape as ensure_rung_rule_source: the rung
    widening runs first, then the table is rebuilt once with the same
    columns and rows in one transaction, through a staged copy that a
    rerun restores or drops. Idempotent."""
    await ensure_rung_rule_source(db)
    conn = await db.connect()

    async def table_sql(name: str):
        cur = await conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (name,))
        row = await cur.fetchone()
        return row[0] if row else None

    main_sql = await table_sql("jit_access_requests")
    staged_sql = await table_sql("jit_access_requests_v60")
    if staged_sql is None and (main_sql is None or "'delegate'" in main_sql):
        return
    if main_sql and staged_sql is None and _RUNG_SOURCE_CHECK not in main_sql:
        logger.warning("jit_access_requests has an unexpected shape; delegation requests stay off")
        return
    await conn.commit()
    await conn.execute("PRAGMA foreign_keys = OFF")
    try:
        await conn.execute("BEGIN IMMEDIATE")
        try:
            if staged_sql is not None:
                rows = 0
                if main_sql is not None:
                    cur = await conn.execute("SELECT COUNT(*) FROM jit_access_requests")
                    rows = (await cur.fetchone())[0]
                if main_sql is None or rows == 0:
                    if main_sql is not None:
                        await conn.execute("DROP TABLE jit_access_requests")
                    await conn.execute("ALTER TABLE jit_access_requests_v60 RENAME TO jit_access_requests")
                else:
                    await conn.execute("DROP TABLE jit_access_requests_v60")
                main_sql = await table_sql("jit_access_requests")
            if main_sql and "'delegate'" not in main_sql and _RUNG_SOURCE_CHECK in main_sql:
                # After the v59 rename SQLite stores the name quoted.
                staged = re.sub(
                    r'^(\s*CREATE\s+TABLE\s+)(["`]?)jit_access_requests\2\s*\(',
                    r"\1jit_access_requests_v60 (",
                    main_sql.replace(_RUNG_SOURCE_CHECK, _DELEGATE_SOURCE_CHECK), count=1,
                )
                if "jit_access_requests_v60 (" not in staged:
                    raise RuntimeError("jit_access_requests could not be staged")
                cur = await conn.execute("PRAGMA table_info(jit_access_requests)")
                cols = ", ".join(r[1] for r in await cur.fetchall())
                await conn.execute(staged)
                await conn.execute(
                    f"INSERT INTO jit_access_requests_v60 ({cols}) SELECT {cols} FROM jit_access_requests"
                )
                await conn.execute("DROP TABLE jit_access_requests")
                await conn.execute("ALTER TABLE jit_access_requests_v60 RENAME TO jit_access_requests")
            await conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_jit_requests_status ON jit_access_requests (status, requested_at)"
            )
            await conn.commit()
        except BaseException:
            await conn.rollback()
            raise
    finally:
        await conn.execute("PRAGMA foreign_keys = ON")
    cur = await conn.execute("PRAGMA foreign_key_check")
    problems = await cur.fetchall()
    if problems:
        logger.warning("jit_access tables: %d rows fail the foreign key check after the v60 rebuild", len(problems))


async def ensure_delegation_tables(db: DatabaseConnection) -> None:
    """Create ``delegations``, add ``terminal_tasks.parent_task_id`` and
    ``app_settings.delegation_policy`` when missing, and allow delegation
    requests on jit_access_requests. Idempotent; PRAGMA guarded."""
    conn = await db.connect()
    cur = await conn.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'delegations'")
    found = await cur.fetchone()
    if found and "'waiting_for_user'" not in (found[0] or ""):
        # An earlier build of this table without the waiting state: rebuilt
        # once, same columns and rows, in one transaction.
        await conn.commit()
        await conn.execute("BEGIN IMMEDIATE")
        try:
            await conn.execute("ALTER TABLE delegations RENAME TO delegations_prev")
            for name in ("idx_delegations_parent", "idx_delegations_child", "idx_delegations_request"):
                await conn.execute(f"DROP INDEX IF EXISTS {name}")
            await conn.execute(DELEGATION_DDL[0])
            cur = await conn.execute("PRAGMA table_info(delegations_prev)")
            cols = ", ".join(r[1] for r in await cur.fetchall())
            await conn.execute(f"INSERT INTO delegations ({cols}) SELECT {cols} FROM delegations_prev")
            await conn.execute("DROP TABLE delegations_prev")
            await conn.commit()
        except BaseException:
            await conn.rollback()
            raise
    for stmt in DELEGATION_DDL:
        await conn.execute(stmt)
    cursor = await conn.execute("PRAGMA table_info(terminal_tasks)")
    task_cols = [r[1] for r in await cursor.fetchall()]
    if task_cols and "parent_task_id" not in task_cols:
        await conn.execute("ALTER TABLE terminal_tasks ADD COLUMN parent_task_id TEXT")
    if task_cols:
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_terminal_tasks_parent ON terminal_tasks (parent_task_id)"
        )
    cursor = await conn.execute("PRAGMA table_info(app_settings)")
    settings_cols = [r[1] for r in await cursor.fetchall()]
    if settings_cols and "delegation_policy" not in settings_cols:
        await conn.execute("ALTER TABLE app_settings ADD COLUMN delegation_policy TEXT")
    await conn.commit()
    await ensure_delegate_rule_source(db)


async def migrate_to_v60(db: DatabaseConnection) -> None:
    """v59 -> v60: governed delegation. A parent link on terminal tasks,
    the delegations table, the delegation policy setting, and delegation
    approvals on jit_access_requests. Idempotent."""
    await ensure_response_rung_tables(db)
    await ensure_delegation_tables(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (60, CURRENT_TIMESTAMP, 'Governed delegation')"
    )
    await conn.commit()
    logger.info("Applied migration v60: governed delegation")


# Worktree isolation: where a task actually runs when it has its own git
# worktree. `workspace` keeps the source folder.
WORKTREE_COLUMNS = (
    ("run_dir", "TEXT"),
    ("worktree_branch", "TEXT"),
    ("worktree_base", "TEXT"),
    ("worktree_state", "TEXT"),
    ("worktree_dirty", "INTEGER"),
    ("worktree_commits", "INTEGER"),
)


async def ensure_worktree_columns(db: DatabaseConnection) -> None:
    """Add the nullable worktree columns to terminal_tasks when missing.
    Idempotent; PRAGMA guarded."""
    conn = await db.connect()
    cursor = await conn.execute("PRAGMA table_info(terminal_tasks)")
    task_cols = [r[1] for r in await cursor.fetchall()]
    if not task_cols:
        return
    for name, kind in WORKTREE_COLUMNS:
        if name not in task_cols:
            await conn.execute(f"ALTER TABLE terminal_tasks ADD COLUMN {name} {kind}")
    await conn.commit()


async def migrate_to_v61(db: DatabaseConnection) -> None:
    """v60 -> v61: worktree isolation for tasks. Nullable run_dir and
    worktree columns on terminal_tasks. Idempotent."""
    await ensure_worktree_columns(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (61, CURRENT_TIMESTAMP, 'Worktree isolation for tasks')"
    )
    await conn.commit()
    logger.info("Applied migration v61: worktree isolation")


async def ensure_response_holds_table(db: DatabaseConnection) -> None:
    """Create ``response_holds``: one row per automatic hold event, with the
    mode at event time and the rule that fired. Idempotent."""
    conn = await db.connect()
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS response_holds ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '', "
        "harness TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT 'shadow', rule TEXT NOT NULL DEFAULT '')"
    )
    await conn.execute("CREATE INDEX IF NOT EXISTS idx_response_holds_mode_ts ON response_holds (mode, ts)")
    # outcome: NULL for a hold, "timed_out" when the call ran before the
    # decision reached the agent, "unflagged" for a record that never blocks.
    cursor = await conn.execute("PRAGMA table_info(response_holds)")
    cols = [r[1] for r in await cursor.fetchall()]
    if "outcome" not in cols:
        await conn.execute("ALTER TABLE response_holds ADD COLUMN outcome TEXT")
    # origin: "terminal" for a session the app did not launch, else NULL.
    if "origin" not in cols:
        await conn.execute("ALTER TABLE response_holds ADD COLUMN origin TEXT")
    await conn.commit()


async def migrate_to_v62(db: DatabaseConnection) -> None:
    """v61 -> v62: hold events for the Automatic actions count. Idempotent."""
    await ensure_response_holds_table(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (62, CURRENT_TIMESTAMP, 'Automatic hold events')"
    )
    await conn.commit()
    logger.info("Applied migration v62: automatic hold events")


RESPONSE_HOLD_RETENTION_DAYS = 30


async def cleanup_old_response_holds(db: DatabaseConnection) -> None:
    """Drop hold events, per-session rule state and session stops older than the 30-day
    retention. Best effort, startup only."""
    try:
        conn = await db.connect()
        window = f"-{RESPONSE_HOLD_RETENTION_DAYS} days"
        await conn.execute(
            "DELETE FROM response_holds WHERE ts < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)", (window,)
        )
        await conn.execute(
            "DELETE FROM session_rule_state WHERE updated_at < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)",
            (window,),
        )
        await conn.execute(
            "DELETE FROM session_stops WHERE ts < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)", (window,)
        )
        await conn.commit()
    except Exception as e:  # noqa: BLE001 - retention never blocks startup
        logger.warning("Hold event cleanup skipped: %s", e)


async def ensure_session_rule_state_table(db: DatabaseConnection) -> None:
    """Create ``session_rule_state``: one row per session with the times
    the named call-time rules were armed and cleared, and the rule ids that
    fired. Timestamps and rule ids only. Idempotent."""
    conn = await db.connect()
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS session_rule_state ("
        "session_id TEXT PRIMARY KEY, cred_read_at TEXT, outside_read_at TEXT, "
        "cleared_cred_at TEXT, cleared_outside_at TEXT, last_held_at TEXT, "
        "fired_rules TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '', "
        "cred_level TEXT, call_count INTEGER NOT NULL DEFAULT 0, cred_call INTEGER, outside_call INTEGER, "
        "last_call_at TEXT)"
    )
    cursor = await conn.execute("PRAGMA table_info(session_rule_state)")
    cols = [r[1] for r in await cursor.fetchall()]
    for name, decl in (("last_held_at", "TEXT"), ("cred_level", "TEXT"),
                       ("call_count", "INTEGER NOT NULL DEFAULT 0"), ("cred_call", "INTEGER"),
                       ("outside_call", "INTEGER"), ("last_call_at", "TEXT")):
        if name not in cols:
            await conn.execute(f"ALTER TABLE session_rule_state ADD COLUMN {name} {decl}")
    await conn.commit()


async def migrate_to_v63(db: DatabaseConnection) -> None:
    """v62 -> v63: per-session state for the named call-time rules. Idempotent."""
    await ensure_session_rule_state_table(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (63, CURRENT_TIMESTAMP, 'Named call-time rule state')"
    )
    await conn.commit()
    logger.info("Applied migration v63: named call-time rule state")


async def ensure_stop_switch_storage(db: DatabaseConnection) -> None:
    """The per agent tool "stop the session and alert" switch and the
    per-session stop record. ``rung_modes.stop_high`` (0 or 1, off by
    default) sits next to the automatic actions mode; ``session_stops`` has
    one row per session the switch acted on: the trigger id, the outcome
    and the time. Ids and states only. Idempotent."""
    conn = await db.connect()
    cursor = await conn.execute("PRAGMA table_info(rung_modes)")
    cols = [r[1] for r in await cursor.fetchall()]
    if cols and "stop_high" not in cols:
        await conn.execute("ALTER TABLE rung_modes ADD COLUMN stop_high INTEGER NOT NULL DEFAULT 0")
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS session_stops ("
        "session_id TEXT PRIMARY KEY, task_id TEXT, harness TEXT NOT NULL DEFAULT '', "
        "trigger TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL DEFAULT '', "
        "test_mode INTEGER NOT NULL DEFAULT 0, alerted INTEGER NOT NULL DEFAULT 0, ts TEXT NOT NULL)"
    )
    await conn.commit()


async def ensure_outbox_alert_kind(db: DatabaseConnection) -> None:
    """Widen the forward-outbox kind vocabulary with `alert`, by the same
    staged rebuild v53 uses inside one ``BEGIN IMMEDIATE``. A widened
    constraint is left alone and an interrupted rebuild is repaired first.
    Idempotent."""
    conn = await db.connect()

    async def _table_sql(name: str) -> str:
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
        row = await cur.fetchone()
        return (row[0] if row else "") or ""

    async def _create_indexes() -> None:
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending "
            "ON external_forward_outbox (forwarder_id, delivered_at, id) "
            "WHERE delivered_at IS NULL"
        )

    leftover = await _table_sql("external_forward_outbox_v64")
    if leftover:
        if await _table_sql("external_forward_outbox"):
            await conn.execute("DROP TABLE external_forward_outbox_v64")
        else:
            await conn.execute(
                "ALTER TABLE external_forward_outbox_v64 RENAME TO external_forward_outbox"
            )
            await _create_indexes()
        await conn.commit()

    existing = await _table_sql("external_forward_outbox")
    if existing and "CHECK" in existing and "'alert'" not in existing:
        try:
            await conn.executescript(
            """
            BEGIN IMMEDIATE;
            CREATE TABLE external_forward_outbox_v64 (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                forwarder_id  INTEGER NOT NULL REFERENCES external_forwarders(id) ON DELETE CASCADE,
                kind          TEXT NOT NULL CHECK (kind IN ('scan', 'output_scan', 'tool_audit', 'task_event', 'generation', 'alert')),
                payload_json  TEXT NOT NULL,
                created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                attempts      INTEGER NOT NULL DEFAULT 0,
                delivered_at  TIMESTAMP,
                last_error    TEXT
            );
            INSERT INTO external_forward_outbox_v64 (
                id, forwarder_id, kind, payload_json, created_at,
                attempts, delivered_at, last_error
            )
            SELECT id, forwarder_id, kind, payload_json, created_at,
                   attempts, delivered_at, last_error
            FROM external_forward_outbox;
            DROP TABLE external_forward_outbox;
            ALTER TABLE external_forward_outbox_v64 RENAME TO external_forward_outbox;
            CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending
                ON external_forward_outbox (forwarder_id, delivered_at, id)
                WHERE delivered_at IS NULL;
            COMMIT;
            """
            )
        except Exception:
            try:
                await conn.execute("ROLLBACK")
            except Exception:
                pass  # no transaction left open to roll back
            raise
    if await _table_sql("external_forward_outbox"):
        await _create_indexes()
    await conn.commit()


async def migrate_to_v64(db: DatabaseConnection) -> None:
    """v63 -> v64: the "stop the session and alert" switch. A per agent tool
    column, the per-session stop record, and `alert` in the forward-outbox
    kind vocabulary. Idempotent."""
    await ensure_response_rung_tables(db)
    await ensure_stop_switch_storage(db)
    await ensure_outbox_alert_kind(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (64, CURRENT_TIMESTAMP, 'Stop the session and alert')"
    )
    await conn.commit()
    logger.info("Applied migration v64: stop the session and alert")


async def ensure_jit_call_fingerprint(db: DatabaseConnection) -> None:
    """``call_fingerprint`` on jit_access_requests and jit_access_grants.

    A request filed by a server path that holds the call with its arguments
    in hand records the call's fingerprint (tool plus a SHA-256 of the
    normalized arguments). An "Allow once" grant copies it and lifts only
    that exact call, one time, in that session. Idempotent."""
    conn = await db.connect()
    wanted = {
        # The bound call's redacted preview (shown to the approver) and the
        # hold kinds that filed the request (re-checked before it is spent).
        # `origin` is "terminal" for a request from a session the app did
        # not launch (its own pool and limits, "Allow once" only).
        "jit_access_requests": (("call_fingerprint", "TEXT"), ("call_preview", "TEXT"),
                                ("held_by", "TEXT"), ("origin", "TEXT")),
        # When a call-bound grant was spent by its call.
        "jit_access_grants": (("call_fingerprint", "TEXT"), ("used_at", "TIMESTAMP")),
    }
    for table, columns in wanted.items():
        cur = await conn.execute(f"PRAGMA table_info({table})")
        cols = {row[1] for row in await cur.fetchall()}
        for name, kind in columns:
            if cols and name not in cols:
                await conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
    await conn.commit()


async def migrate_to_v65(db: DatabaseConnection) -> None:
    """v64 -> v65: approvals bound to one call ("Allow once"). Idempotent."""
    await ensure_jit_call_fingerprint(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (65, CURRENT_TIMESTAMP, 'Approvals bound to one call')"
    )
    await conn.commit()
    logger.info("Applied migration v65: approvals bound to one call")


async def ensure_activity_time_indexes(db: DatabaseConnection) -> None:
    """Indexes leading on the row time of tool_call_audit and
    llm_cost_records, so "what was active in the last few minutes" reads a
    range instead of the whole table. Idempotent."""
    conn = await db.connect()
    for table, name, column in (
        ("tool_call_audit", "idx_tool_call_audit_called_at", "called_at"),
        # Same name and shape as the fresh-install schema (models.py), so an
        # install created from it keeps its one index.
        ("llm_cost_records", "idx_cost_records_recorded_at", "recorded_at DESC"),
    ):
        cur = await conn.execute(f"PRAGMA table_info({table})")
        if column.split()[0] in {row[1] for row in await cur.fetchall()}:
            await conn.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({column})")
    await conn.commit()


async def migrate_to_v66(db: DatabaseConnection) -> None:
    """v65 -> v66: time indexes for the Live sessions read. Idempotent."""
    await ensure_activity_time_indexes(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (66, CURRENT_TIMESTAMP, 'Time indexes for live sessions')"
    )
    await conn.commit()
    logger.info("Applied migration v66: time indexes for live sessions")


async def ensure_egress_host_time_index(db: DatabaseConnection) -> None:
    """(host, timestamp) on egress_audit, so "has this device reached this
    host before?" is one index probe (suspicious egress, new-host rule).
    Idempotent."""
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(egress_audit)")
    if {"host", "timestamp"} <= {row[1] for row in await cur.fetchall()}:
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_egress_audit_host_time ON egress_audit (host, timestamp)")
    await conn.commit()


async def migrate_to_v67(db: DatabaseConnection) -> None:
    """v66 -> v67: host and time index for egress alerts. Idempotent."""
    await ensure_egress_host_time_index(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (67, CURRENT_TIMESTAMP, 'Host and time index for egress alerts')"
    )
    await conn.commit()
    logger.info("Applied migration v67: host and time index for egress alerts")


async def ensure_cache_cost_columns(db: DatabaseConnection) -> None:
    """Cache write tokens on cost records and per-model cache rates on the
    pricing table. Nullable, so older rows and older pricing files keep
    working. Idempotent."""
    conn = await db.connect()
    for table, column, decl in (
        ("llm_cost_records", "input_cache_write_tokens", "INTEGER DEFAULT 0"),
        ("model_pricing", "cache_read_per_million", "REAL"),
        ("model_pricing", "cache_write_per_million", "REAL"),
        ("model_pricing", "long_context_json", "TEXT"),
    ):
        cur = await conn.execute(f"PRAGMA table_info({table})")
        cols = {row[1] for row in await cur.fetchall()}
        if cols and column not in cols:
            await conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
    cur = await conn.execute("PRAGMA table_info(llm_cost_records)")
    if {"agent_id", "request_id"} <= {row[1] for row in await cur.fetchall()}:
        # One cost record per (agent, request): duplicate sends are skipped.
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_llm_cost_records_agent_request "
            "ON llm_cost_records (agent_id, request_id)")
    await conn.commit()


async def migrate_to_v68(db: DatabaseConnection) -> None:
    """v67 -> v68: cache write tokens and cache rates for cost records. Idempotent."""
    await ensure_cache_cost_columns(db)
    conn = await db.connect()
    await conn.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
        "VALUES (68, CURRENT_TIMESTAMP, 'Cache write tokens and cache rates')"
    )
    await conn.commit()
    logger.info("Applied migration v68: cache write tokens and cache rates")


async def migrate_to_v69(db: DatabaseConnection) -> None:
    """v68 -> v69: stored ``input_tokens`` is the uncached part for every
    provider. Only rows known to hold the full prompt drop their cache reads
    and writes from ``input_tokens``, once:

    - Hermes plugin records (``agent_id = 'hermes'``, sent with
      ``input_includes_cached`` set, any provider);
    - proxy recorder rows (``runtime_kind = 'llm-proxy'``, or untagged with a
      ``session_id`` from 6.0/6.1) and OTLP generation
      rows (``span_id`` set), stored as the provider reported them, where that
      provider's input counts the cache (OpenAI, Gemini and others).

    Every other ``/costs/track`` row (OpenClaw, OpenCode, the SDKs) was sent
    uncached and is left alone. Costs are unchanged. One transaction; runs
    once."""
    from securevector.app.database.repositories.costs import input_includes_cached, provider_known

    cache = "(COALESCE(input_cached_tokens, 0) + COALESCE(input_cache_write_tokens, 0))"
    full = f"{cache} > 0 AND input_tokens >= {cache}"
    not_openclaw = "COALESCE(agent_id, '') != 'openclaw-agent' AND COALESCE(agent_id, '') NOT LIKE 'agent:%'"
    # Before 6.2 only the proxy recorder set session_id on /costs/track rows,
    # and 6.0/6.1 proxy rows were stored with runtime_kind NULL.
    untagged_proxy = "(runtime_kind IS NULL AND span_id IS NULL AND session_id IS NOT NULL)"
    reported = (f"(span_id IS NOT NULL OR runtime_kind = 'llm-proxy' OR {untagged_proxy}) "
                f"AND COALESCE(agent_id, '') != 'hermes' "
                f"AND {not_openclaw}")
    async with db.transaction() as conn:
        cur = await conn.execute("SELECT 1 FROM schema_version WHERE version = 69")
        if await cur.fetchone() is not None:
            return
        await conn.execute(
            f"UPDATE llm_cost_records SET input_tokens = input_tokens - {cache} "
            f"WHERE agent_id = 'hermes' AND span_id IS NULL AND {full}"
        )
        cur = await conn.execute(f"SELECT DISTINCT provider, model_id FROM llm_cost_records WHERE {full} AND {reported}")
        for provider, model_id in await cur.fetchall():
            if not provider_known(provider) or not input_includes_cached(provider, model_id):
                continue
            await conn.execute(
                f"UPDATE llm_cost_records SET input_tokens = input_tokens - {cache} "
                f"WHERE provider IS ? AND model_id IS ? AND {full} AND {reported}",
                (provider, model_id),
            )
        await conn.execute(
            "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
            "VALUES (69, CURRENT_TIMESTAMP, 'Uncached input tokens for every provider')"
        )
    logger.info("Applied migration v69: uncached input tokens for every provider")


async def migrate_to_v70(db: DatabaseConnection) -> None:
    """v69 -> v70: one cost record per (agent_id, request_id). Exact
    duplicates are removed first, keeping the earliest row of each pair,
    then a unique index replaces the check-then-insert dedupe. Rows with no
    ``request_id`` are untouched. One transaction; runs once."""
    async with db.transaction() as conn:
        cur = await conn.execute("SELECT 1 FROM schema_version WHERE version = 70")
        if await cur.fetchone() is not None:
            return
        await conn.execute(
            "DELETE FROM llm_cost_records WHERE request_id IS NOT NULL AND rowid NOT IN ("
            " SELECT rowid FROM ("
            "  SELECT rowid, ROW_NUMBER() OVER ("
            "   PARTITION BY agent_id, request_id ORDER BY recorded_at, rowid) AS n"
            "  FROM llm_cost_records WHERE request_id IS NOT NULL"
            " ) WHERE n = 1)"
        )
        await conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_cost_records_agent_request "
            "ON llm_cost_records (agent_id, request_id) WHERE request_id IS NOT NULL"
        )
        await conn.execute(
            "INSERT OR IGNORE INTO schema_version (version, applied_at, description) "
            "VALUES (70, CURRENT_TIMESTAMP, 'Unique cost record per agent and request')"
        )
    logger.info("Applied migration v70: unique cost record per agent and request")


_GOVERNANCE_OUTBOX_KINDS = ("egress", "approval_request", "harness_coverage")


async def ensure_cloud_approval_storage(db: DatabaseConnection) -> None:
    """Cloud sync of governance rows and approvals from SecureVector Cloud.

    - Widens the forward-outbox kind vocabulary with `egress`,
      `approval_request` and `harness_coverage` (fleet-only rows), by the same
      staged rebuild ensure_outbox_alert_kind uses.
    - `decision_source` on jit_access_requests: NULL or 'local' for a
      decision made in this app, 'cloud' for one applied from the cloud.
    - `cloud_approval_state`: the local-only cloud approvals setting plus
      sync markers. Nothing synced from the cloud ever writes it.
    - `cloud_approval_shared`: which requests were sent to the cloud, with
      the last state sent, so each state change goes up once.
    Idempotent."""
    conn = await db.connect()

    async def _table_sql(name: str) -> str:
        cur = await conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
        row = await cur.fetchone()
        return (row[0] if row else "") or ""

    leftover = await _table_sql("external_forward_outbox_v67")
    if leftover:
        if await _table_sql("external_forward_outbox"):
            await conn.execute("DROP TABLE external_forward_outbox_v67")
        else:
            await conn.execute(
                "ALTER TABLE external_forward_outbox_v67 RENAME TO external_forward_outbox"
            )
        await conn.commit()

    existing = await _table_sql("external_forward_outbox")
    if existing and "CHECK" in existing and "'approval_request'" not in existing:
        try:
            await conn.executescript(
            """
            BEGIN IMMEDIATE;
            CREATE TABLE external_forward_outbox_v67 (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                forwarder_id  INTEGER NOT NULL REFERENCES external_forwarders(id) ON DELETE CASCADE,
                kind          TEXT NOT NULL CHECK (kind IN ('scan', 'output_scan', 'tool_audit', 'task_event', 'generation', 'alert', 'egress', 'approval_request', 'harness_coverage')),
                payload_json  TEXT NOT NULL,
                created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                attempts      INTEGER NOT NULL DEFAULT 0,
                delivered_at  TIMESTAMP,
                last_error    TEXT
            );
            INSERT INTO external_forward_outbox_v67 (
                id, forwarder_id, kind, payload_json, created_at,
                attempts, delivered_at, last_error
            )
            SELECT id, forwarder_id, kind, payload_json, created_at,
                   attempts, delivered_at, last_error
            FROM external_forward_outbox;
            DROP TABLE external_forward_outbox;
            ALTER TABLE external_forward_outbox_v67 RENAME TO external_forward_outbox;
            CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending
                ON external_forward_outbox (forwarder_id, delivered_at, id)
                WHERE delivered_at IS NULL;
            COMMIT;
            """
            )
        except Exception:
            try:
                await conn.execute("ROLLBACK")
            except Exception:
                pass  # no transaction left open to roll back
            raise
    if await _table_sql("external_forward_outbox"):
        await conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_external_forward_outbox_pending "
            "ON external_forward_outbox (forwarder_id, delivered_at, id) "
            "WHERE delivered_at IS NULL"
        )

    cur = await conn.execute("PRAGMA table_info(jit_access_requests)")
    cols = {row[1] for row in await cur.fetchall()}
    if cols and "decision_source" not in cols:
        await conn.execute("ALTER TABLE jit_access_requests ADD COLUMN decision_source TEXT")

    await conn.execute(
        "CREATE TABLE IF NOT EXISTS cloud_approval_state ("
        " key TEXT PRIMARY KEY,"
        " value TEXT NOT NULL,"
        " updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    )
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS cloud_approval_shared ("
        " request_id TEXT PRIMARY KEY,"
        " last_state TEXT NOT NULL,"
        " cloud_approvable INTEGER NOT NULL DEFAULT 0,"
        " shared_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        " updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    )
    await conn.commit()


async def ensure_action_protection_column(db: DatabaseConnection) -> None:
    """``app_settings.action_protection_enabled``: the default action rules
    on agent tool calls (on by default). Idempotent."""
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(app_settings)")
    cols = [r[1] for r in await cur.fetchall()]
    if cols and "action_protection_enabled" not in cols:
        await conn.execute(
            "ALTER TABLE app_settings ADD COLUMN action_protection_enabled INTEGER NOT NULL DEFAULT 1")
    await conn.commit()


async def ensure_remote_access_column(db: DatabaseConnection) -> None:
    """``app_settings.remote_access``: the remote access mode state as JSON
    (off by default; the token only as a salted hash). Idempotent."""
    conn = await db.connect()
    cur = await conn.execute("PRAGMA table_info(app_settings)")
    cols = [r[1] for r in await cur.fetchall()]
    if cols and "remote_access" not in cols:
        await conn.execute("ALTER TABLE app_settings ADD COLUMN remote_access TEXT")
    await conn.commit()


async def ensure_feedback_marks_table(db: DatabaseConnection) -> None:
    """``feedback_marks``: a person's "was this right?" mark on one detection
    (threat_intel_records.id), block or hold (tool_call_audit.id), with the
    rule id the row carries. One mark per item. Local only; never read by
    enforcement. Idempotent."""
    conn = await db.connect()
    cur = await conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feedback_marks'")
    existed = await cur.fetchone() is not None
    await conn.execute(
        "CREATE TABLE IF NOT EXISTS feedback_marks ("
        "item_kind TEXT NOT NULL CHECK (item_kind IN ('detection', 'block', 'hold')), "
        "item_id TEXT NOT NULL, rule_id TEXT NOT NULL, "
        "verdict TEXT NOT NULL CHECK (verdict IN ('right', 'wrong')), "
        "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, "
        "PRIMARY KEY (item_kind, item_id))"
    )
    await conn.execute("CREATE INDEX IF NOT EXISTS idx_feedback_marks_rule ON feedback_marks (rule_id)")
    if not existed:
        from securevector.app.database.repositories.feedback_marks import backfill_false_positives

        try:
            await backfill_false_positives(conn)
        except Exception as e:  # noqa: BLE001 - the marks start empty; never blocks startup
            logger.warning("False-positive backfill skipped: %s", e)
    await conn.commit()
