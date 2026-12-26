"""Dataset catalogue: references only, nothing is bundled or downloaded.

Names and links were selected from
https://github.com/shramos/Awesome-Cybersecurity-Datasets
(commit 5ddb4b6be1d1aab91ce5e2f05c36e4432bf06489),
which declares no licence, so none of its descriptive text is copied. No
dataset licence has been verified: confirm the publisher's terms before use.
"""

from __future__ import annotations

_RESTRICTED = "Restricted: {} content is outside this knowledge base. Do not import it."
_CATALOGUE_SOURCE = "https://github.com/shramos/Awesome-Cybersecurity-Datasets"
_CATALOGUE_COMMIT = "5ddb4b6be1d1aab91ce5e2f05c36e4432bf06489"

_ENTRIES: tuple[tuple[str, str, str, str], ...] = (
    ("LANL Unified Host and Network", "network", "https://csr.lanl.gov/data/2017.html", ""),
    ("LANL Multi-Source Cyber Events", "network", "https://csr.lanl.gov/data/cyber1/", ""),
    ("CIC datasets", "network", "https://www.unb.ca/cic/datasets/index.html", ""),
    ("KDD Cup 1999", "network", "http://kdd.ics.uci.edu/databases/kddcup99/kddcup99.html", ""),
    ("CTU-13", "network", "https://www.stratosphereips.org/datasets-ctu13/", ""),
    (
        "ADFA Intrusion Detection",
        "host",
        "https://www.unsw.adfa.edu.au/unsw-canberra-cyber/cybersecurity/ADFA-IDS-Datasets/",
        "",
    ),
    ("Public Security Log Sharing", "host", "http://log-sharing.dreamhosters.com/", ""),
    ("SecRepo samples", "logs", "http://www.secrepo.com/", ""),
    ("SecRepo web logs", "logs", "http://www.secrepo.com/self.logs/", ""),
    (
        "CSIC 2010 HTTP",
        "web",
        "http://web.archive.org/web/20130924222653/http://iec.csic.es/dataset",
        "",
    ),
    (
        "JavaScript Vulnerability Dataset",
        "secure-code",
        "http://www.inf.u-szeged.hu/~ferenc/papers/JSVulnerabilityDataSet/",
        "",
    ),
    (
        "UCI Phishing Websites",
        "phishing",
        "https://archive.ics.uci.edu/ml/datasets/phishing+websites",
        "",
    ),
    (
        "TREC 2007 Spam Corpus",
        "email",
        "https://plg.uwaterloo.ca/~gvcormac/treccorpus07/about.html",
        "",
    ),
    (
        "OpenDNS public domain lists",
        "domains",
        "https://github.com/opendns/public-domain-lists",
        "",
    ),
    (
        "EMBER feature dataset",
        "binaries",
        "https://github.com/endgameinc/ember",
        "Feature metadata only; never import binaries.",
    ),
    ("Malware sample collections", "malware", "", _RESTRICTED.format("malware sample")),
    ("Password and wordlist collections", "passwords", "", _RESTRICTED.format("credential")),
    ("Web attack payload collections", "payloads", "", _RESTRICTED.format("exploit payload")),
)


def dataset_catalogue() -> list[dict[str, object]]:
    return [
        {
            "name": name,
            "category": category,
            "url": url,
            "licence": "unverified",
            "licence_status": "operator_verification_required",
            "licence_url": "",
            "catalogue_source": _CATALOGUE_SOURCE,
            "catalogue_commit": _CATALOGUE_COMMIT,
            "provenance": "Catalogue reference only; no dataset file or catalogue prose is copied.",
            "importable": not note.startswith("Restricted"),
            "note": note,
        }
        for name, category, url, note in _ENTRIES
    ]
