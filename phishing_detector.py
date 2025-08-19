# enhanced_phishing_detector.py
import re
import urllib.parse
import unicodedata
from dataclasses import dataclass
from collections import deque
from typing import List, Dict, Tuple, Optional, Set
from enum import Enum

# ---------------------------
# Classification Levels
# ---------------------------
class ClassificationLevel(Enum):
    CONFIRMED_LEGITIMATE = "confirmed_legitimate"
    SAFE = "safe"
    SUSPICIOUS = "suspicious" 
    LIKELY_PHISHING = "likely_phishing"
    CONFIRMED_PHISHING = "confirmed_phishing"

# ---------------------------
# Config & Lexicons
# ---------------------------
# Common confusable substitutions
CONFUSABLES_CHAR = {
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "8": "b", "6": "g",
    "9": "g", "2": "z", "4": "a", "а": "a", "е": "e", "о": "o", "р": "p", 
    "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j"
}

CONFUSABLES_MULTI = [
    (re.compile(r"rn"), "m"),
    (re.compile(r"vv"), "w"),
    (re.compile(r"cl"), "d"),
    (re.compile(r"nn"), "m"),
]

# Suspicious keywords scanned in host + path + query
SUSPICIOUS_PATTERNS = [
    "login", "signin", "sign-in", "secure", "security-check", "verification",
    "verify", "update", "confirm", "account", "billing", "support", "password",
    "reset", "wallet", "crypto", "airdrop", "exchange", "gift", "prize", "bonus",
    "free", "limited", "urgent", "appeal", "unlock", "mfa", "otp", "suspended",
    "blocked", "expired", "warning", "alert", "recover", "restore", "activate",
    "validate", "auth", "authentication", "session", "timeout", "maintenance"
]

# High-risk TLDs often abused
HIGH_RISK_TLDS = {
    "xyz", "top", "club", "online", "info", "click", "rest", "link", "kim",
    "monster", "buzz", "work", "country", "gq", "tk", "cf", "ml", "icu",
    "ga", "live", "space", "site", "website", "store", "shop", "digital",
    "download", "loan", "win", "bid", "cricket", "review", "stream"
}

# Medium-risk TLDs (require additional scrutiny)
MEDIUM_RISK_TLDS = {
    "biz", "cc", "tv", "me", "pw", "to", "ws", "am", "fm", "li", "co",
    "io", "ly", "st", "nu", "ag", "sc", "ac", "sh", "la", "mn"
}

# Trusted TLDs (generally legitimate)
TRUSTED_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int", "aero", "museum",
    "coop", "jobs", "mobi", "travel", "tel", "post", "xxx", "asia", "cat"
}

# 50+ legitimate domains (major brands and services)
LEGITIMATE_DOMAINS = {
    # Tech giants
    "google.com", "gmail.com", "youtube.com", "android.com", "chrome.com",
    "apple.com", "icloud.com", "itunes.com", "mac.com", "me.com",
    "microsoft.com", "windows.com", "office.com", "outlook.com", "live.com",
    "hotmail.com", "skype.com", "onedrive.com", "azure.com", "sharepoint.com",
    
    # Social media
    "facebook.com", "instagram.com", "whatsapp.com", "messenger.com",
    "snapchat.com", "tiktok.com", "twitter.com", "x.com", "linkedin.com",
    "reddit.com", "pinterest.com", "discord.com", "telegram.org",
    
    # E-commerce
    "amazon.com", "aws.amazon.com", "alibaba.com", "aliexpress.com",
    "ebay.com", "etsy.com", "shopify.com", "walmart.com", "target.com",
    
    # Financial services
    "paypal.com", "stripe.com", "square.com", "cashapp.com", "wise.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com", "citi.com",
    "capitalone.com", "hsbc.com", "barclays.com", "revolut.com",
    
    # Crypto exchanges
    "coinbase.com", "binance.com", "kraken.com", "bitfinex.com",
    "blockchain.com", "metamask.io", "okx.com", "bybit.com",
    
    # Email providers
    "yahoo.com", "protonmail.com", "zoho.com", "aol.com", "yandex.com",
    "mail.com", "tutanota.com", "fastmail.com",
    
    # Cloud & productivity
    "dropbox.com", "box.com", "mega.nz", "wetransfer.com", "github.com",
    "gitlab.com", "bitbucket.org", "adobe.com", "zoom.us", "slack.com",
    
    # Entertainment
    "netflix.com", "spotify.com", "twitch.tv", "steam.com", "epicgames.com",
    "roblox.com", "minecraft.net", "ea.com", "activision.com",
    
    # News & media
    "bbc.com", "cnn.com", "nytimes.com", "reuters.com", "bloomberg.com",
    "theguardian.com", "washingtonpost.com", "wsj.com", "forbes.com",
    
    # Government & education
    "gov.uk", "gov.au", "canada.ca", "irs.gov", "usps.com", "dhl.com",
    "ups.com", "fedex.com", "mit.edu", "stanford.edu", "harvard.edu"
}

# High-value brand SLDs for typosquatting detection
BRAND_SLDS = {
    # Tech brands
    "google", "apple", "microsoft", "amazon", "facebook", "meta", "twitter",
    "instagram", "youtube", "linkedin", "github", "dropbox", "adobe", "zoom",
    "netflix", "spotify", "discord", "telegram", "whatsapp", "snapchat",
    
    # Financial
    "paypal", "stripe", "coinbase", "binance", "chase", "wells", "citi",
    "hsbc", "barclays", "revolut", "wise", "cashapp", "venmo",
    
    # E-commerce
    "ebay", "etsy", "shopify", "walmart", "target", "alibaba", "aliexpress",
    
    # Email providers
    "gmail", "yahoo", "outlook", "protonmail", "hotmail", "zoho", "aol",
    
    # Others
    "steam", "twitch", "roblox", "minecraft", "epicgames", "tesla", "uber",
    "airbnb", "booking", "expedia", "tripadvisor"
}

def load_brand_lexicon(extra_path: str = "brands.txt") -> Set[str]:
    """
    Optionally extend brand list from a newline-delimited file (SLDs only).
    Lines starting with '#' are ignored.
    """
    brands = set(BRAND_SLDS)
    try:
        with open(extra_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                # allow 'google.com' forms too
                if "." in line:
                    parts = line.split(".")
                    if len(parts) >= 2 and parts[-2]:
                        brands.add(parts[-2])
                else:
                    brands.add(line)
    except Exception:
        pass
    return brands

# ---------------------------
# Utilities
# ---------------------------
def idna_decode(label: str) -> str:
    try:
        return label.encode("ascii", "ignore").decode("idna").lower()
    except Exception:
        return label.lower()

def normalize_unicode_nfkc(s: str) -> str:
    return unicodedata.normalize("NFKC", s)

def has_mixed_scripts(s: str) -> bool:
    has_latin, has_cyrillic, has_greek = False, False, False
    for ch in s:
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            has_latin = True
        elif "CYRILLIC" in name:
            has_cyrillic = True
        elif "GREEK" in name:
            has_greek = True
    return sum([has_latin, has_cyrillic, has_greek]) > 1

def extract_url_parts(url: str) -> Tuple[str, str]:
    if not url:
        return "", ""
    
    parsed = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc or parsed.path.split("/")[0] if parsed.path else ""
    
    # Handle credentials in URL
    if "@" in host:
        host = host.split("@", 1)[1]
    
    # Remove port
    if ":" in host:
        host = host.split(":", 1)[0]
    
    host = host.strip().lower()
    
    # Remove www prefix
    if host.startswith("www."):
        host = host[4:]
    
    # Normalize Unicode and IDNA
    host = idna_decode(normalize_unicode_nfkc(host))
    
    # Extract path and query
    rest = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    rest = normalize_unicode_nfkc(rest.lower())
    
    return host, rest

def normalize_host_confusables(host: str) -> str:
    out = []
    for ch in host:
        out.append(CONFUSABLES_CHAR.get(ch, ch))
    folded = "".join(out)
    for rx, repl in CONFUSABLES_MULTI:
        folded = rx.sub(repl, folded)
    return folded

def split_domain(host: str) -> Tuple[str, str]:
    if not host:
        return "", ""
    parts = host.split(".")
    if len(parts) < 2:
        return host, ""
    return parts[-2], parts[-1]

def get_full_domain(host: str) -> str:
    """Get the registrable domain (SLD.TLD)"""
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) < 2:
        return host
    return ".".join(parts[-2:])

def count_digits_in_host(host: str) -> int:
    return sum(1 for c in host if c.isdigit())

def has_suspicious_patterns_in_structure(host: str) -> List[str]:
    """Detect suspicious structural patterns"""
    issues = []
    
    if re.search(r'\d+[a-z]+\d+', host):
        issues.append("Mixed digits and letters pattern")
    
    if host.count("-") > 3:
        issues.append("Excessive hyphens")
    
    if re.search(r'-{2,}', host):
        issues.append("Multiple consecutive hyphens")
    
    if len(host.replace(".", "")) > 40:
        issues.append("Unusually long hostname")
    
    return issues

# ---------------------------
# Aho–Corasick multi-pattern matcher
# ---------------------------
class AhoNode:
    __slots__ = ("next", "fail", "out")
    
    def __init__(self):
        self.next: Dict[str, int] = {}
        self.fail: int = 0
        self.out: Set[str] = set()

class AhoCorasick:
    def __init__(self, patterns: List[str]):
        self.nodes = [AhoNode()]
        for pat in patterns:
            self._insert(pat.lower())
        self._build()
    
    def _insert(self, pat: str):
        s = 0
        for ch in pat:
            if ch not in self.nodes[s].next:
                self.nodes[s].next[ch] = len(self.nodes)
                self.nodes.append(AhoNode())
            s = self.nodes[s].next[ch]
        self.nodes[s].out.add(pat)
    
    def _build(self):
        q = deque()
        for _, nxt in self.nodes[0].next.items():
            self.nodes[nxt].fail = 0
            q.append(nxt)
        
        while q:
            v = q.popleft()
            for ch, nxt in self.nodes[v].next.items():
                q.append(nxt)
                f = self.nodes[v].fail
                while f and ch not in self.nodes[f].next:
                    f = self.nodes[f].fail
                self.nodes[nxt].fail = self.nodes[f].next.get(ch, 0)
                self.nodes[nxt].out |= self.nodes[self.nodes[nxt].fail].out
    
    def search(self, text: str) -> List[Tuple[int, str]]:
        s = 0
        matches: List[Tuple[int, str]] = []
        for i, ch in enumerate(text):
            while s and ch not in self.nodes[s].next:
                s = self.nodes[s].fail
            s = self.nodes[s].next.get(ch, 0)
            if self.nodes[s].out:
                for pat in self.nodes[s].out:
                    matches.append((i, pat))
        return matches

# ---------------------------
# Distances
# ---------------------------
def damerau_levenshtein(a: str, b: str) -> int:
    """
    Optimal String Alignment distance (handles single adjacent transpositions).
    """
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    
    d = [[0]*(lb+1) for _ in range(la+1)]
    for i in range(la+1): 
        d[i][0] = i
    for j in range(lb+1): 
        d[0][j] = j
    
    for i in range(1, la+1):
        for j in range(1, lb+1):
            cost = 0 if a[i-1] == b[j-1] else 1
            d[i][j] = min(
                d[i-1][j] + 1,        # deletion
                d[i][j-1] + 1,        # insertion
                d[i-1][j-1] + cost    # substitution
            )
            # transposition
            if i > 1 and j > 1 and a[i-1] == b[j-2] and a[i-2] == b[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + 1)
    
    return d[la][lb]

def typo_threshold(n: int) -> int:
    """
    Dynamic threshold for typo-likeness vs brand length.
    """
    if n <= 4:
        return 1
    if n <= 8:
        return 2
    return 3

# ---------------------------
# Enhanced Detector
# ---------------------------
@dataclass
class Decision:
    classification: ClassificationLevel
    confidence: float
    score: float
    reasons: List[str]
    evidence: Dict

class PhishingDetector:
    def __init__(
        self,
        suspicious_patterns: Optional[List[str]] = None,
        high_risk_tlds: Optional[Set[str]] = None,
        brand_slds: Optional[Set[str]] = None,
        legitimate_domains: Optional[Set[str]] = None,
    ):
        self.ac = AhoCorasick([p.lower() for p in (suspicious_patterns or SUSPICIOUS_PATTERNS)])
        self.high_risk_tlds = set(high_risk_tlds or HIGH_RISK_TLDS)
        self.medium_risk_tlds = set(MEDIUM_RISK_TLDS)
        self.trusted_tlds = set(TRUSTED_TLDS)
        self.brands = set(brand_slds or load_brand_lexicon())
        self.legitimate_domains = set(legitimate_domains or LEGITIMATE_DOMAINS)
    
    def classify(self, url: str) -> Decision:
        if not url or not url.strip():
            return Decision(
                ClassificationLevel.SUSPICIOUS,
                0.5,
                0.5,
                ["Empty or invalid URL"],
                {"url": url}
            )
        
        host_raw, rest_text = extract_url_parts(url)
        if not host_raw:
            return Decision(
                ClassificationLevel.SUSPICIOUS,
                0.6,
                0.6,
                ["Could not extract hostname from URL"],
                {"url": url, "host_raw": host_raw}
            )
        
        host_norm = normalize_host_confusables(host_raw)
        labels = host_norm.split(".") if host_norm else []
        sld, tld = split_domain(host_norm)
        full_domain = get_full_domain(host_norm)
        
        reasons: List[str] = []
        evidence: Dict = {
            "url": url,
            "host_raw": host_raw,
            "host_normalized": host_norm,
            "sld": sld,
            "tld": tld,
            "full_domain": full_domain,
        }
        
        # Check if it's a known legitimate domain first
        if full_domain in self.legitimate_domains or host_raw in self.legitimate_domains:
            return Decision(
                ClassificationLevel.CONFIRMED_LEGITIMATE,
                0.95,
                0.0,
                ["Domain matches known legitimate service"],
                evidence
            )
        
        score = 0.0
        risk_factors = 0
        
        # 1) Confusable substitutions
        if host_norm != host_raw:
            sld_raw, _ = split_domain(host_raw)
            dist = damerau_levenshtein(sld_raw, sld)
            evidence["confusable_distance"] = dist
            if dist >= 1:
                reasons.append("Suspicious character substitutions detected")
                score += 0.4
                risk_factors += 1
        
        # 2) Keyword patterns analysis
        keyword_matches = self.ac.search(host_norm) + self.ac.search(rest_text)
        if keyword_matches:
            uniq = sorted(set(p for _, p in keyword_matches))
            reasons.append(f"Suspicious keywords found: {uniq[:5]}")
            evidence["keyword_matches"] = uniq
            score += min(0.5, len(uniq) * 0.1)
            risk_factors += 1
        
        # 3) TLD risk assessment
        if tld in self.high_risk_tlds:
            reasons.append(f"High-risk TLD: .{tld}")
            score += 0.4
            risk_factors += 1
        elif tld in self.medium_risk_tlds:
            reasons.append(f"Medium-risk TLD: .{tld}")
            score += 0.2
            risk_factors += 1
        elif tld not in self.trusted_tlds and tld:
            reasons.append(f"Uncommon TLD: .{tld}")
            score += 0.1
        
        # 4) Structural analysis
        structural_issues = has_suspicious_patterns_in_structure(host_raw)
        if structural_issues:
            reasons.extend(structural_issues)
            score += len(structural_issues) * 0.1
            risk_factors += len(structural_issues)
        
        # Deep subdomain analysis
        if host_norm.count(".") >= 3:
            reasons.append("Deep subdomain nesting (potentially suspicious)")
            score += 0.2
            risk_factors += 1
        
        # Digit analysis
        digit_count = count_digits_in_host(host_norm)
        if digit_count > 3:
            reasons.append(f"Excessive digits in hostname ({digit_count})")
            score += 0.2
            risk_factors += 1
        
        # Mixed script analysis
        if has_mixed_scripts(host_raw):
            reasons.append("Mixed-script characters (possible homograph attack)")
            score += 0.6
            risk_factors += 2
        
        # 5) Brand impersonation analysis
        brand_risks = self._analyze_brand_impersonation(host_norm, labels, sld)
        if brand_risks:
            reasons.extend(brand_risks["reasons"])
            evidence.update(brand_risks["evidence"])
            score += brand_risks["score"]
            risk_factors += brand_risks["risk_factors"]
        
        # Normalize score
        score = min(score, 1.0)
        
        # Determine classification and confidence
        classification, confidence = self._determine_classification(score, risk_factors, reasons)
        
        return Decision(classification, confidence, score, reasons, evidence)
    
    def _analyze_brand_impersonation(self, host_norm: str, labels: List[str], sld: str) -> Dict:
        brand_reasons = []
        brand_evidence = {}
        brand_score = 0.0
        brand_risk_factors = 0
        
        # Brand tokens in subdomains
        if len(labels) >= 3:
            sub_labels = labels[:-2]
            brand_hits = []
            for brand in self.brands:
                for label in sub_labels:
                    if brand in label and brand != label:
                        brand_hits.append(brand)
            
            if brand_hits:
                unique_hits = sorted(set(brand_hits))
                brand_reasons.append(f"Brand names in subdomains: {unique_hits[:3]}")
                brand_evidence["brand_tokens_subdomain"] = unique_hits
                brand_score += 0.5
                brand_risk_factors += 1
        
        # Typosquatting detection
        brand_similarities = []
        for brand in self.brands:
            distance = damerau_levenshtein(sld, brand)
            threshold = typo_threshold(len(brand))
            
            if 0 < distance <= threshold:
                brand_similarities.append((brand, distance))
        
        if brand_similarities:
            brand_similarities.sort(key=lambda x: (x[1], x[0]))
            top_matches = brand_similarities[:5]
            brand_reasons.append(f"Typosquatting similarity to: {top_matches}")
            brand_evidence["brand_similarities"] = brand_similarities[:10]
            # Higher score for closer matches
            brand_score += 0.7 if any(d == 1 for _, d in top_matches) else 0.4
            brand_risk_factors += 1
        
        # Brand token blending in SLD
        blended_brands = [brand for brand in self.brands if brand in sld and sld != brand]
        if blended_brands:
            brand_reasons.append(f"Brand names embedded in domain: {sorted(set(blended_brands))[:3]}")
            brand_evidence["blended_brands"] = sorted(set(blended_brands))
            brand_score += 0.6
            brand_risk_factors += 1
        
        return {
            "reasons": brand_reasons,
            "evidence": brand_evidence,
            "score": brand_score,
            "risk_factors": brand_risk_factors
        }
    
    def _determine_classification(self, score: float, risk_factors: int, reasons: List[str]) -> Tuple[ClassificationLevel, float]:
        # If no suspicious indicators
        if not reasons:
            return ClassificationLevel.SAFE, 0.9
        
        # High confidence phishing indicators
        high_risk_indicators = [
            "Mixed-script characters",
            "Typosquatting similarity",
            "Brand names in subdomains"
        ]
        
        has_high_risk = any(any(indicator in reason for indicator in high_risk_indicators) for reason in reasons)
        
        # Classification logic
        if score >= 0.8 or (score >= 0.6 and has_high_risk):
            return ClassificationLevel.LIKELY_PHISHING, 0.85
        elif score >= 0.5 or risk_factors >= 3:
            return ClassificationLevel.SUSPICIOUS, 0.7
        elif score >= 0.2 or risk_factors >= 1:
            return ClassificationLevel.SUSPICIOUS, 0.6
        else:
            return ClassificationLevel.SAFE, 0.8

# ---------------------------
# Demo & Testing
# ---------------------------
if __name__ == "__main__":
    detector = PhishingDetector()
    
    test_urls = [
        # Legitimate domains
        "www.google.com",
        "gmail.com",
        "paypal.com",
        "amazon.com",
        "microsoft.com",
        
        # Typosquatting
        "googel.com",
        "payp4l.com", 
        "arnazon.com",
        "microsaft.com",
        "g00gle.com",
        
        # Brand impersonation
        "google-security.com",
        "paypal.com.verify.top",
        "login.amazon-aws.xyz",
        "secure.microsoft-office.club",
        
        # Suspicious structures
        "login123secure.info",
        "verify-account-urgent.click",
        "security.check.update.online",
        
        # Mixed scripts / homographs
        "аpple.com",  # Cyrillic 'a'
        "gооgle.com",  # Cyrillic 'o'
        
        # High-risk TLDs
        "legitimate-service.tk",
        "bank-security.gq",
        
        # Safe but suspicious TLD
        "mycompany.xyz",
        "startup123.info",
        
        # Complex cases
        "paypal-billing-update.secure-verification.top/login?account=verify&session=expired",
        "amazon.com.security-check.phishing-site.com/urgent-update"
    ]
    
    print("Enhanced Phishing Detection Results")
    print("=" * 60)
    
    for url in test_urls:
        result = detector.classify(url)
        
        # Emoji mapping for classifications
        emoji_map = {
            ClassificationLevel.CONFIRMED_LEGITIMATE: "✅",
            ClassificationLevel.SAFE: "🟢", 
            ClassificationLevel.SUSPICIOUS: "🟡",
            ClassificationLevel.LIKELY_PHISHING: "🟠",
            ClassificationLevel.CONFIRMED_PHISHING: "🔴"
        }
        
        emoji = emoji_map.get(result.classification, "❓")
        classification_name = result.classification.value.replace("_", " ").title()
        
        print(f"\n{url}")
        print(f"  {emoji} {classification_name} (Score: {result.score:.2f}, Confidence: {result.confidence:.2f})")
        
        for reason in result.reasons:
            print(f"    • {reason}")
        
        if result.evidence.get("brand_similarities"):
            print(f"    Brand matches: {result.evidence['brand_similarities'][:3]}")
    
    print("\n" + "=" * 60)
    print("Classification Levels:")
    print("✅ Confirmed Legitimate - Known safe domains")
    print("🟢 Safe - No suspicious indicators detected") 
    print("🟡 Suspicious - Some risk factors present")
    print("🟠 Likely Phishing - Multiple risk factors")
    print("🔴 Confirmed Phishing - High-confidence threats")