"""Deduplication and consolidation of multi-source vulnerability advisories."""

from knowyourdeps.models import VulnerabilityRecord


def deduplicate_advisories(
    advisories: list[VulnerabilityRecord],
) -> list[VulnerabilityRecord]:
    """Merge advisories that share common CVE or GHSA identifiers.

    Preserves richest metadata across OSV, NVD, and GitHub.
    """
    deduped_map: dict[str, VulnerabilityRecord] = {}
    id_to_key: dict[str, str] = {}

    for adv in advisories:
        all_ids = [adv.id] + [a for a in adv.aliases if a]
        canonical_key: str | None = None

        for identifier in all_ids:
            if identifier in id_to_key:
                canonical_key = id_to_key[identifier]
                break

        if canonical_key and canonical_key in deduped_map:
            existing = deduped_map[canonical_key]

            # Merge aliases
            combined_aliases = set(existing.aliases + adv.aliases + [adv.id])
            existing.aliases = [a for a in combined_aliases if a != existing.id]

            # Prefer resolved CVE and GHSA IDs
            if not existing.cve_id and adv.cve_id:
                existing.cve_id = adv.cve_id
            if not existing.ghsa_id and adv.ghsa_id:
                existing.ghsa_id = adv.ghsa_id

            # Fill missing metadata
            if not existing.fixed_version and adv.fixed_version:
                existing.fixed_version = adv.fixed_version
            if (not existing.affected_range or existing.affected_range == "All prior versions") and adv.affected_range:
                existing.affected_range = adv.affected_range
            if not existing.cwe and adv.cwe:
                existing.cwe = adv.cwe
            if not existing.cvss_score and adv.cvss_score:
                existing.cvss_score = adv.cvss_score
            if not existing.cvss_vector and adv.cvss_vector:
                existing.cvss_vector = adv.cvss_vector
            if not existing.details and adv.details:
                existing.details = adv.details

            # Affects flag is affirmative if any source reports it
            if adv.affects_installed_version:
                existing.affects_installed_version = True

            # Merge source URLs
            if not existing.source_urls.nvd and adv.source_urls.nvd:
                existing.source_urls.nvd = adv.source_urls.nvd
            if not existing.source_urls.github and adv.source_urls.github:
                existing.source_urls.github = adv.source_urls.github
            if not existing.source_urls.osv and adv.source_urls.osv:
                existing.source_urls.osv = adv.source_urls.osv

        else:
            key = adv.id
            deduped_map[key] = adv.model_copy(deep=True)
            for identifier in all_ids:
                id_to_key[identifier] = key

    # Return list sorted: affecting first, then severity
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    results = list(deduped_map.values())
    results.sort(
        key=lambda a: (
            0 if a.affects_installed_version else 1,
            severity_rank.get(a.severity, 5),
            a.published_at,
        ),
        reverse=False,
    )
    return results
