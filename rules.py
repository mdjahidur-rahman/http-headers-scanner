from dataclasses import dataclass

@dataclass
class Finding:
    header: str
    status: str
    severity: str
    value: str | None
    message: str
    recommendation: str

def get_header_value(headers, header_name):
    wanted_name = header_name.lower()

    for name, value in headers.items():
        if name.lower() == wanted_name:
            return value

    return None

def check_hsts(headers):
    header_name = "Strict-Transport-Security"
    recommendation = "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains"

    value = get_header_value(headers, header_name)

    if value is None:
        return Finding(
            header=header_name,
            status="missing",
            severity="high",
            value=None,
            message="HSTS header is missing. Browsers are not told to use HTTPS only.",
            recommendation=recommendation,
        )

    max_age = None
    include_subdomains = None

    directives = value.split(";")

    for directive in directives:
        clean_directive = directive.strip().lower()

        if clean_directive.startswith("max-age="):
            max_age_text = clean_directive.split("=", 1)[1].strip()

            try:
                max_age = int(max_age_text)
            except ValueError:
                max_age = None

        if clean_directive == "includesubdomains":
            include_subdomains = True

    if max_age is None or max_age < 31536000:
        return Finding(
            header=header_name,
            status="weak",
            severity="high",
            value=value,
            message="HSTS is present but max-age is missing, invalid, or shorter than one year.",
            recommendation=recommendation,
        )

    if include_subdomains:
        ok_recommendation = ""
    else:
        ok_recommendation = "Consider adding includeSubDomains to protect subdomains too."

    return Finding(
        header=header_name,
        status="ok",
        severity="high",
        value=value,
        message="HSTS is present with max-age of at least one year.",
        recommendation=ok_recommendation,
    )

def check_x_frame_options(headers):
    header_name = "X-Frame-Options"
    recommendation = "Add header: X-Frame-Options: DENY (or SAMEORIGIN if your own pages must frame this page)"

    value = get_header_value(headers, header_name)

    if value is None:
        csp_value = get_header_value(headers, "Content-Security-Policy")

        if csp_value is not None:
            directives = parse_csp(csp_value)
            frame_ancestors = directives.get("frame-ancestors", [])

            if "'none'" in frame_ancestors or "'self'" in frame_ancestors:
                return Finding(
                    header=header_name,
                    status="ok",
                    severity="medium",
                    value="CSP frame-ancestors " + " ".join(frame_ancestors),
                    message="X-Frame-Options is missing, but CSP frame-ancestors restricts framing.",
                    recommendation="",
                )

    if value is None:
        return Finding(
            header=header_name,
            status="missing",
            severity="medium",
            value=None,
            message="X-Frame-Options header is missing. Other sites may frame this page for clickjacking.",
            recommendation=recommendation,
        )

    clean_value = value.strip().lower()

    if clean_value == "deny" or clean_value== "sameorigin":
        return Finding(
            header=header_name,
            status="ok",
            severity="medium",
            value=value,
            message="Framing is restricted, which helps prevent clickjacking.",
            recommendation="",
        )

    return Finding(
        header=header_name,
        status="weak",
        severity="medium",
        value=value,
        message="X-Frame-Options is present but the value is not DENY or SAMEORIGIN, so browsers may ignore it.",
        recommendation=recommendation,
    )

def check_x_content_type_options(headers):
    header_name = "X-Content-Type-Options"
    recommendation = "Add header: X-Content-Type-Options: nosniff"

    value = get_header_value(headers, header_name)

    if value is None:
        return Finding(
            header=header_name,
            status="missing",
            severity="medium",
            value=None,
            message="X-Content-Type-Options header is missing. Browsers may guess file types by sniffing content.",
            recommendation=recommendation,
        )

    clean_value = value.strip().lower()

    if clean_value == "nosniff":
        return Finding(
            header=header_name,
            status="ok",
            severity="medium",
            value=value,
            message="MIME sniffing is disabled with nosniff.",
            recommendation="",
        )

    return Finding(
            header=header_name,
            status="weak",
            severity="medium",
            value=value,
            message="X-Content-Type-Options is present but the value is not nosniff, so browsers may ignore it.",
            recommendation=recommendation,
        )

def parse_csp(value):

    directives = {}
    parts = value.split(";")

    for part in parts:
        clean_part = part.strip()

        if clean_part == "":
            continue

        pieces = clean_part.split()
        directive_name = pieces[0].lower()

        sources = []
        for piece in pieces[1:]:
            sources.append(piece.lower())

        directives[directive_name] = sources

    return directives


def check_content_security_policy(headers):
    header_name = "Content-Security-Policy"
    recommendation = "Add a strict CSP, for example: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

    value = get_header_value(headers, header_name)

    if value is None:
        return Finding(
            header=header_name,
            status="missing",
            severity="high",
            value=None,
            message="Content-Security-Policy header is missing. The browser has no allowlist for scripts and other resources.",
            recommendation=recommendation,
        )

    directives = parse_csp(value)

    if "script-src" in directives:
        script_sources = directives["script-src"]
    elif "default-src" in directives:
        script_sources = directives["default-src"]
    else:
        script_sources = []

    if len(script_sources) == 0:
        return Finding(
            header=header_name,
            status="weak",
            severity="high",
            value=value,
            message="CSP is present but it does not restrict scripts with script-src or default-src.",
            recommendation=recommendation,
        )

    dangerous_sources = ["'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:"]

    for source in script_sources:
        if source in dangerous_sources:
            return Finding(
                header=header_name,
                status="weak",
                severity="high",
                value=value,
                message=f"CSP allows dangerous script source: {source}",
                recommendation="Remove unsafe script sources from script-src/default-src and allow only trusted script locations.",
            )

    return Finding(
        header=header_name,
        status="ok",
        severity="high",
        value=value,
        message="CSP is present and script sources are restricted without unsafe-inline, unsafe-eval, or wildcards.",
        recommendation="",
    )

def check_referrer_policy(headers):
    header_name = "Referrer-Policy"
    recommendation = "Add header: Referrer-Policy: strict-origin-when-cross-origin"

    value = get_header_value(headers, header_name)

    if value is None:
        return Finding(
            header=header_name,
            status="missing",
            severity="low",
            value=None,
            message="Referrer-Policy header is missing. Full URLs may leak to other sites in the Referer header.",
            recommendation=recommendation,
        )

    policies = value.split(",")
    clean_value = policies[-1].strip().lower()

    strong_policies = [
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    ]

    if clean_value in strong_policies:
        return Finding(
            header=header_name,
            status="ok",
            severity="low",
            value=value,
            message="Referrer-Policy limits how much URL information leaks to other sites.",
            recommendation="",
        )

    return Finding(
        header=header_name,
        status="weak",
        severity="low",
        value=value,
        message="Referrer-Policy is present but the value may leak full URLs to other sites.",
        recommendation=recommendation,
    )

def check_permissions_policy(headers):
    header_name = "Permissions-Policy"
    recommendation = "Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()"

    value = get_header_value(headers, header_name)

    if value is None:
        return Finding(
            header=header_name,
            status="missing",
            severity="low",
            value=None,
            message="Permissions-Policy header is missing. Camera, microphone, and geolocation are not restricted by policy.",
            recommendation=recommendation,
        )

    features = {}

    parts = value.split(",")

    for part in parts:
        clean_part = part.strip().lower()

        if "=" not in clean_part:
            continue

        feature_name, allowlist = clean_part.split("=", 1)
        features[feature_name.strip()] = allowlist.strip()

    sensitive_features = ["camera", "microphone", "geolocation", "payment", "usb"]

    for feature_name in sensitive_features:
        if features.get(feature_name) == "*":
            return Finding(
                header=header_name,
                status="weak",
                severity="low",
                value=value,
                message=f"Permissions-Policy allows {feature_name} for all origins with *.",
                recommendation=recommendation,
            )

    required_features = ["camera", "microphone", "geolocation"]
    restricted_values = ["()", "(self)"]

    for feature_name in required_features:
        if features.get(feature_name) not in restricted_values:
            return Finding(
                header=header_name,
                status="weak",
                severity="low",
                value=value,
                message="Permissions-Policy is present but camera, microphone, and geolocation are not all restricted.",
                recommendation=recommendation,
            )

    return Finding(
        header=header_name,
        status="ok",
        severity="low",
        value=value,
        message="Camera, microphone, and geolocation are restricted by Permissions-Policy.",
        recommendation="",
    )         