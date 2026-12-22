"""Taxonomie des détecteurs : 9 familles et leurs classes de vulnérabilité.

ChainSight vise 9 familles de détecteurs (~54 classes). Seules deux familles sont
implémentées pour l'instant (`client_side` et `injection`, partiellement) ; la taxonomie
complète est déclarée ici pour servir de contrat stable aux prochains détecteurs.

Chaque entrée est un identifiant (slug). Les slugs réellement reliés à une `VulnClass`
du modèle figurent dans `VULN_CLASS_BY_SLUG` ; les autres restent `VulnClass.OTHER`
tant qu'aucune classe dédiée n'existe (on n'ajoute pas 54 enums inutilisés).

Échelle de preuve associée (voir `PoeLevel`) : 0 aucune preuve, 1 indice, 2 probable,
3 exploitation confirmée, 4 impact démontré. Un Goal n'est prouvé qu'à partir de 3.
"""

from chainsight.state.models import VulnClass

# Famille de détecteurs -> classes de vulnérabilité couvertes (slugs).
DETECTOR_FAMILIES: dict[str, tuple[str, ...]] = {
    "injection": (
        "sqli",
        "blind_sqli",
        "nosql_injection",
        "command_injection",
        "ldap_injection",
        "xpath_injection",
        "server_side_template_injection",
        "host_header_injection",
    ),
    "client_side": (
        "reflected_xss",
        "stored_xss",
        "dom_xss",
        "csrf",
        "clickjacking",
        "open_redirect",
    ),
    "broken_access_control": (
        "idor",
        "path_traversal",
        "forced_browsing",
        "privilege_escalation",
        "missing_function_level_access_control",
        "mass_assignment",
    ),
    "authentication": (
        "default_credentials",
        "brute_force",
        "weak_password_policy",
        "credential_stuffing",
        "jwt_misconfiguration",
        "mfa_bypass",
    ),
    "session_management": (
        "session_fixation",
        "insecure_session_cookie",
        "predictable_session_token",
        "session_not_invalidated",
        "overlong_session_lifetime",
    ),
    "server_side_request_forgery": (
        "ssrf",
        "blind_ssrf",
        "cloud_metadata_exposure",
        "dns_rebinding",
    ),
    "security_misconfiguration": (
        "cors_misconfiguration",
        "missing_security_headers",
        "directory_listing",
        "verbose_error_messages",
        "default_files_exposed",
        "insecure_http_methods",
        "weak_tls_configuration",
    ),
    "sensitive_data_exposure": (
        "information_disclosure",
        "secrets_in_javascript",
        "backup_file_exposure",
        "pii_exposure",
        "source_code_disclosure",
        "api_key_leak",
    ),
    "business_logic_and_files": (
        "unrestricted_file_upload",
        "insecure_deserialization",
        "race_condition",
        "business_logic_bypass",
        "xml_external_entity",
        "remote_code_execution",
    ),
}

# Slugs reliés à une VulnClass concrète du modèle. Le reste reste `OTHER` pour l'instant.
VULN_CLASS_BY_SLUG: dict[str, VulnClass] = {
    "sqli": VulnClass.SQLI,
    "reflected_xss": VulnClass.REFLECTED_XSS,
    "idor": VulnClass.IDOR,
    "ssrf": VulnClass.SSRF,
    "remote_code_execution": VulnClass.RCE,
}
