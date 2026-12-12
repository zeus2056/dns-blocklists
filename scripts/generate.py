
import json
import re
import urllib.request
from pathlib import Path

# Official AdGuard source
SOURCE_URL = (
    "https://adguardteam.github.io/"
    "HostlistsRegistry/assets/services.json"
)

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "lists"

# Excluded streaming services
EXCLUDED_SERVICES = {
    "youtube",
    "qq",
    "weibo",
    "yy",
}

# Only approved domains for sensitive services
RESTRICTED_SERVICES = {
    "apple_streaming": {
        "applemusic.apple",
        "music.apple.com",
        "tv.apple.com",
        "tv.g.apple.com",
        "tv.v.aaplimg.com",
        "hls-svod-aoc-ve.itunes.g.aaplimg.com",
    },
    "claro": {
        "clarovideo.com",
        "claromusica.com",
    },
    "fifa": {
        "fifaplus.com",
    },
    "vivo_play": {
        "vivoplay.com.br",
        "vivoplay.net",
    },
}

# Domains excluded to prevent collateral blocking
EXCLUDED_DOMAINS = {
    "fast.com",
    "itunes.apple.com",
    "itunes.g.aaplimg.com",
    "itunes.com",
    "plex.direct",
    "samsungcloud.tv",
    "fifa.com",
    "claro.com",
    "amazonaws.com",
    "akamaihd.net",
    "akamaized.net",
    "cloudfront.net",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtubei.googleapis.com",
    "ytimg.com",
    "ggpht.com",
}

# Additional streaming exclusions
STREAMING_EXCLUSIONS = {
    "bilibiligame.cn",
    "bilibiligame.co",
    "bilibiligame.net",
    "bilibilipay.cn",
    "bilibilipay.com",
    "biligame.co",
    "biligame.com",
    "biligame.net",
    "espncricinfo.com",
    "iheartmedia.com",
}

# Valid DNS domain format
DOMAIN_PATTERN = re.compile(
    r"(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


def download_source():
    request = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "DNSBL-Generator/1.0"},
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.load(response)

    services = data["blocked_services"]

    if not isinstance(services, list) or not services:
        raise ValueError("Invalid AdGuard source")

    return services


def parse_rule(rule):
    rule = rule.strip().lower()

    if rule.startswith("||"):
        wildcard = True
        domain = rule[2:]

    elif rule.startswith("|"):
        wildcard = False
        domain = rule[1:]

    else:
        return None

    domain = domain.removesuffix("^")

    if not DOMAIN_PATTERN.fullmatch(domain):
        return None

    return domain, wildcard


def related_domains(first, second):
    return (
        first == second
        or first.endswith("." + second)
        or second.endswith("." + first)
    )


def get_youtube_domains(services):
    protected = set()

    for service in services:
        if service["id"] != "youtube":
            continue

        for rule in service["rules"]:
            parsed = parse_rule(rule)

            if parsed:
                protected.add(parsed[0])

    if not protected:
        raise ValueError("YouTube protection data missing")

    return protected


def generate_list(services, category, youtube_domains):
    domains = set()
    skipped = []
    service_count = 0

    for service in services:
        if service.get("group") != category:
            continue

        service_id = service["id"]

        if service_id in EXCLUDED_SERVICES:
            continue

        service_count += 1

        for rule in service["rules"]:
            parsed = parse_rule(rule)

            if not parsed:
                skipped.append((service_id, rule, "Unsupported rule"))
                continue

            domain, wildcard = parsed

            if domain in EXCLUDED_DOMAINS:
                skipped.append((service_id, rule, "Excluded domain"))
                continue

            if category == "streaming":

                if domain in STREAMING_EXCLUSIONS:
                    skipped.append((service_id, rule, "Collateral risk"))
                    continue

                if service_id in RESTRICTED_SERVICES:
                    allowed = RESTRICTED_SERVICES[service_id]

                    if domain not in allowed:
                        skipped.append((service_id, rule, "Restricted service"))
                        continue

            if any(
                related_domains(domain, protected)
                for protected in youtube_domains
            ):
                skipped.append((service_id, rule, "YouTube protection"))
                continue

            # Include the root domain
            domains.add(domain)

            # Include subdomains when required
            if wildcard:
                domains.add("*." + domain)

    if not domains:
        raise ValueError(f"Generated {category} list is empty")

    print(f"\n=== {category.upper()} ===")
    print(f"Services: {service_count}")
    print(f"DNSBL entries: {len(domains)}")
    print(f"Skipped rules: {len(skipped)}")

    for service_id, rule, reason in skipped:
        print(f"SKIPPED | {service_id} | {rule} | {reason}")

    return sorted(domains)


def write_list(filename, category, domains):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    output_file = OUTPUT_DIR / filename

    header = [
        "# DNSBL Blocklist",
        f"# Category: {category}",
        "# Source: AdGuard HostlistsRegistry",
        "# https://github.com/AdguardTeam/HostlistsRegistry",
        f"# Entries: {len(domains)}",
        "# Format: Domain and wildcard",
        "# YouTube excluded",
        "",
    ]

    content = "\n".join(header + domains) + "\n"

    output_file.write_text(content, encoding="utf-8")

    print(f"Created: {output_file}")


def main():
    services = download_source()
    youtube_domains = get_youtube_domains(services)

    gaming = generate_list(
        services, "gaming", youtube_domains
    )

    streaming = generate_list(
        services, "streaming", youtube_domains
    )

    write_list("gaming.txt", "Gaming", gaming)
    write_list("streaming.txt", "Streaming", streaming)

    print("\nAll blocklists generated successfully.")


if __name__ == "__main__":
    main()
