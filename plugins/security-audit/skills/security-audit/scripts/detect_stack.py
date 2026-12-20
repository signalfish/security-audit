#!/usr/bin/env python3
"""Detect the repository's stack and the plan_run.py feature flags, with evidence.

Until this script existed the orchestrator set plan_run.py's nine `--has-*` flags by
hand from its Phase 1 inventory, and an unset flag drops a whole chapter as "not
applicable" -- which looks exactly like a chapter that does not apply. Nothing told a
reader whether `--has-llm` was absent because the repository has no LLM surface or
because nobody remembered to pass it. This script makes the first answer mechanical
and checkable: every flag it raises carries the file and line that raised it.

THE BIAS IS DELIBERATELY TOWARDS DETECTING. A false negative silently loses an ASVS
chapter; a false positive costs one unit that reports the chapter does not apply. So
a single credible signal is enough -- but no signal is ever reported without evidence
the orchestrator can open and check, and none comes from prose. A README that says
"we plan to add OAuth" raises nothing: Markdown, reStructuredText, AsciiDoc and plain
text files are never content-scanned (requirements*.txt is a manifest, not prose).
Comments in code ARE scanned, because telling a comment from code needs a parser per
language and a commented-out OAuth callback is still worth one unit's look.

The profile is input to plan_run.py, not a replacement for the orchestrator's
judgement: plan_run UNIONS it with the CLI flags, so it can add a flag and never
remove one.

Usage:
    python3 detect_stack.py --root <repo> --json-out <run_dir>/stack-profile.json
    python3 detect_stack.py                      # current directory, stdout only
    python3 detect_stack.py --max-bytes 10000000 # a smaller read budget

plan_run.py reads <run_dir>/stack-profile.json by default, so writing it there is all
the wiring a run needs.

What is read
------------
Files come from `git ls-files --cached --others --exclude-standard` (tracked plus
untracked-but-not-ignored, because new code is still code under review), falling back
to a walk bounded at 100,000 files. Skipped, and counted in notes:

* any path with a component in SKIP_DIRS (node_modules, vendor, dist, build, .git,
  target, virtualenvs, ...), and the audit's own output under a TOP-LEVEL
  security-audit/ or security-review/ -- its prose names every feature by design;
* minified and generated files (*.min.js, *.map, lockfiles) and files over 1 MB;
* lines over 2,000 characters (minified or data, never a hand-written signal);
* this script itself, whose pattern tables name every signal it looks for.

Manifests are read first, then everything else in path order, until --max-bytes
(default 50 MB) is spent. If the budget runs out, `truncated` is true and the notes
say how many files went unread: a feature in those files can be missed, and the
orchestrator must say so rather than read a short profile as a clean one.

Output (stdout, and --json-out if given) -- STABLE for plan_run.py and the orchestrator:

    {
      "schema_version": "1.0",
      "generated":     "<UTC ISO-8601>",
      "root":          "<absolute path scanned>",
      "files_scanned": <int: files whose content was read>,
      "bytes_read":    <int>,
      "truncated":     <bool: the byte budget or the walk bound was hit>,
      "stacks":   [{"name": "python", "evidence": ["<item>", ...]}, ...],   # by name
      "features": {"has_api": {"detected": <bool>, "evidence": ["<item>", ...],
                               "test_only_evidence": ["<item>", ...]},
                   ... one key for each of the nine plan_run.py feature flags ...},
      "suggested_args": ["--stack", "python", "--has-api", ...],
      "manifests": ["<repo-relative path>", ...],
      "notes":     ["<sentence>", ...]
    }

An evidence item is one of
    "path:line: <matched text>"        a code or config signal (the match only, never
                                       the whole line, so a secret beside it is not
                                       copied into the profile)
    "path: dependency <name>"          a manifest dependency
    "path: <description>"              a file whose presence is the signal
At most EVIDENCE_CAP items per feature or stack. `detected` is true exactly when
`evidence` is non-empty. has_oauth_interactive implies has_oauth, and the implied
item says so.

Exit codes:
    0    profile written
    2    bad arguments -- --root is not a directory, or --json-out's directory does
         not exist
    70   internal error: a defect in this script, not a finding about the repository
    130  interrupted
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"
SCRIPT_NAME = "detect_stack.py"

# Kept in step with plan_run.FEATURE_FLAGS; test_detect_stack pins the two together.
FEATURE_FLAGS = ("has_llm", "has_mobile", "has_api", "has_frontend",
                 "has_oauth", "has_oauth_interactive", "has_jwt", "has_webrtc",
                 "has_files")

EVIDENCE_CAP = 5
MAX_FILE_BYTES = 1_000_000
DEFAULT_MAX_BYTES = 50_000_000
MAX_WALK_FILES = 100_000
MAX_LINE_CHARS = 2000
MATCH_TEXT_CHARS = 80

SKIP_DIRS = frozenset({
    ".git", "node_modules", "vendor", "dist", "build", "target", "out",
    "bower_components", "jspm_packages", "__pycache__", ".venv", "venv", "env",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt",
    ".svelte-kit", ".turbo", ".parcel-cache", ".cache", "coverage", "htmlcov",
    "Pods", "DerivedData", ".gradle", ".dart_tool", ".terraform", "site-packages",
})
# The audit's own output, at the top level only -- plan_run.AUDIT_OUTPUT_PREFIXES.
AUDIT_OUTPUT_PREFIXES = ("security-audit/", "security-review/")

LOCKFILES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lockb", "bun.lock", "poetry.lock", "pdm.lock", "uv.lock", "Pipfile.lock",
    "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock", "pubspec.lock",
    "Podfile.lock", "packages.lock.json", "gradle.lockfile",
})

# Never content-scanned: prose. A feature named in documentation is a plan or a
# description, not a surface, and the README test pins that.
PROSE_EXTS = frozenset({".md", ".markdown", ".rst", ".adoc", ".asciidoc", ".txt",
                        ".rtf", ".org"})

SCAN_EXTS = frozenset({
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".vue", ".svelte", ".astro", ".go", ".rs", ".rb", ".erb", ".rake", ".php",
    ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".cs", ".cshtml",
    ".razor", ".fs", ".swift", ".m", ".mm", ".dart", ".html", ".htm", ".ejs", ".hbs",
    ".handlebars", ".jinja", ".jinja2", ".j2", ".twig", ".liquid", ".mustache",
    ".json", ".yaml", ".yml", ".toml", ".xml", ".plist", ".properties", ".ini",
    ".cfg", ".conf", ".env", ".sh", ".bash", ".graphql", ".gql", ".proto", ".tf",
    ".ex", ".exs", ".lua", ".pl", ".c", ".cc", ".cpp", ".h", ".hpp",
})
SCAN_NAMES = frozenset({"Dockerfile", "Gemfile", "Podfile", "Pipfile", "Procfile",
                        "Rakefile", "Makefile", ".env"})

LANGUAGE_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go", ".rs": "rust", ".rb": "ruby", ".php": "php",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".cs": "dotnet", ".fs": "dotnet", ".swift": "swift", ".dart": "dart",
    ".m": "objective-c", ".mm": "objective-c", ".ex": "elixir", ".exs": "elixir",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
}

FRONTEND_EXTS = frozenset({".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte",
                           ".astro", ".erb", ".ejs", ".hbs", ".handlebars", ".jinja",
                           ".jinja2", ".j2", ".twig", ".liquid", ".mustache",
                           ".cshtml", ".razor"})

# ---------------------------------------------------------------------------
# Dependency table: (regex over the lower-cased dependency name, stacks, features).
# One name can hit several rows. Names are matched whole (fullmatch), so a row for
# "jwt" does not fire on "jwt-decode-helper-for-docs" unless it says so.
# ---------------------------------------------------------------------------
_API, _FE, _FILES, _JWT = "has_api", "has_frontend", "has_files", "has_jwt"
_OAUTH, _OAUTHI, _RTC = "has_oauth", "has_oauth_interactive", "has_webrtc"
_LLM, _MOB = "has_llm", "has_mobile"

DEPENDENCY_RULES: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    # --- Python web
    (r"django", ("django",), (_API,)),
    (r"djangorestframework|django-ninja|graphene(-django)?|strawberry-graphql|ariadne",
     (), (_API,)),
    (r"flask", ("flask",), (_API,)),
    (r"fastapi", ("fastapi",), (_API,)),
    (r"starlette|aiohttp|tornado|bottle|sanic|falcon|pyramid|quart|litestar|"
     r"chalice|connexion|uvicorn|gunicorn|hypercorn|grpcio", (), (_API,)),
    # --- JS web
    (r"express", ("express",), (_API,)),
    (r"koa|fastify|@nestjs/core|@hapi/hapi|hapi|restify|hono|elysia|"
     r"apollo-server(-.*)?|@apollo/server|graphql-yoga|express-graphql|type-graphql|"
     r"@trpc/server|socket\.io|ws|serverless|@vercel/node|@netlify/functions|"
     r"firebase-functions|@azure/functions|@grpc/grpc-js|@remix-run/node|h3|nitropack",
     (), (_API,)),
    (r"next", ("nextjs", "react"), (_API, _FE)),
    (r"nuxt", ("vue",), (_API, _FE)),
    (r"@sveltejs/kit", ("svelte",), (_API, _FE)),
    (r"react|react-dom", ("react",), (_FE,)),
    (r"vue", ("vue",), (_FE,)),
    (r"@angular/core", ("angular",), (_FE,)),
    (r"svelte", ("svelte",), (_FE,)),
    (r"solid-js|preact|lit|gatsby|astro|jquery|ember-source|alpinejs|htmx\.org|"
     r"@remix-run/react|vite", (), (_FE,)),
    # --- Go
    (r"github\.com/gin-gonic/gin|github\.com/labstack/echo(/v\d+)?|"
     r"github\.com/gofiber/fiber(/v\d+)?|github\.com/gorilla/mux|"
     r"github\.com/go-chi/chi(/v\d+)?|google\.golang\.org/grpc|"
     r"github\.com/99designs/gqlgen|github\.com/graphql-go/graphql|"
     r"github\.com/beego/beego(/v\d+)?|github\.com/julienschmidt/httprouter|"
     r"github\.com/aws/aws-lambda-go", (), (_API,)),
    # --- Ruby
    (r"rails|railties|actionpack", ("rails",), (_API,)),
    (r"sinatra|grape|hanami|roda|rack", (), (_API,)),
    # --- Rust
    (r"actix-web|axum|rocket|warp|tide|poem|tonic|hyper|lambda_http", (), (_API,)),
    (r"yew|leptos|dioxus", (), (_FE,)),
    # --- PHP
    (r"laravel/framework|laravel/lumen-framework", ("laravel",), (_API,)),
    (r"symfony/(framework-bundle|http-kernel|routing)|slim/slim|cakephp/cakephp|"
     r"yiisoft/yii2|codeigniter4/framework", (), (_API,)),
    # --- Java / Kotlin (group:artifact and bare artifactId both appear)
    (r"(org\.springframework\.boot:)?spring-boot-starter(-web|-webflux)?|"
     r"(org\.springframework:)?spring-web(mvc|flux)?|org\.springframework\.boot",
     ("spring",), (_API,)),
    (r"(org\.springframework\.boot:)?spring-boot-starter-thymeleaf", ("spring",),
     (_FE,)),
    (r"javax\.ws\.rs.*|jakarta\.ws\.rs.*|io\.quarkus.*|quarkus-.*|io\.micronaut.*|"
     r"micronaut-.*|io\.javalin.*|javalin|io\.dropwizard.*|dropwizard-.*|"
     r"io\.ktor.*|ktor-server-.*|jersey-.*|io\.vertx.*", (), (_API,)),
    # --- .NET
    (r"microsoft\.aspnetcore.*|microsoft\.net\.sdk\.web", ("dotnet",), (_API,)),
    (r"microsoft\.aspnetcore\.components.*", ("dotnet",), (_FE,)),
    # --- BaaS. The database is exposed as an API (PostgREST, Firestore rules), and
    #     both issue JWTs that the repository's rules and functions trust.
    (r"@supabase/.*|supabase|supabase-py|supabase_flutter|supabase-js",
     ("supabase",), (_API, _JWT)),
    (r"firebase|@firebase/.*|firebase_core|firebase_auth|cloud_firestore",
     ("firebase",), (_API,)),
    (r"firebase-admin|firebase_admin", ("firebase",), (_API, _JWT)),
    # --- Files
    (r"python-multipart|django-storages|flask-uploads|flask-reuploaded|"
     r"multer(-s3)?|formidable|busboy|express-fileupload|@fastify/multipart|"
     r"@aws-sdk/client-s3|@aws-sdk/s3-request-presigner|@aws-sdk/lib-storage|"
     r"google-cloud-storage|@google-cloud/storage|@supabase/storage-js|minio|"
     r"carrierwave|shrine|activestorage|paperclip|uploadthing|react-dropzone|"
     r"@uppy/.*|filepond|react-filepond|azure-storage-blob|@azure/storage-blob|"
     r"aws-sdk-s3|league/flysystem.*|spatie/laravel-medialibrary|"
     r"commons-fileupload|image_picker|file_picker|expo-document-picker|"
     r"expo-image-picker|react-native-image-picker|react-native-document-picker",
     (), (_FILES,)),
    # --- JWT
    (r"pyjwt|python-jose|jwcrypto|josepy|djangorestframework-simplejwt|"
     r"flask-jwt-extended|fastapi-jwt-auth|jsonwebtoken|jose|jwt-decode|"
     r"express-jwt|passport-jwt|@nestjs/jwt|jwks-rsa|njwt|fast-jwt|"
     r"@fastify/jwt|koa-jwt|github\.com/golang-jwt/jwt(/v\d+)?|"
     r"github\.com/dgrijalva/jwt-go|github\.com/lestrrat-go/jwx(/v\d+)?|"
     r"gopkg\.in/square/go-jose\.v\d|github\.com/go-jose/go-jose(/v\d+)?|jwt|"
     r"io\.jsonwebtoken.*|jjwt.*|com\.auth0:java-jwt|java-jwt|"
     r"com\.nimbusds:nimbus-jose-jwt|nimbus-jose-jwt|"
     r"spring-security-oauth2-jose|system\.identitymodel\.tokens\.jwt|"
     r"microsoft\.aspnetcore\.authentication\.jwtbearer|firebase/php-jwt|"
     r"lcobucci/jwt|tymon/jwt-auth|dart_jsonwebtoken", (), (_JWT,)),
    # --- OAuth, any grant (service accounts and client_credentials count here)
    (r"authlib|oauthlib|requests-oauthlib|msal|google-auth|oic|pyoidc|"
     r"django-oauth-toolkit|passport-oauth2|openid-client|oidc-provider|"
     r"simple-oauth2|client-oauth2|google-auth-library|@azure/msal-node|"
     r"@okta/.*|auth0|@auth0/.*|golang\.org/x/oauth2|"
     r"github\.com/coreos/go-oidc(/v\d+)?|oauth2|openidconnect|doorkeeper|"
     r"(org\.springframework\.boot:)?spring-boot-starter-oauth2-resource-server|"
     r"spring-security-oauth2-.*|microsoft\.identity\..*|identityserver4|"
     r"duende\.identityserver|league/oauth2-server|laravel/passport|"
     r"keycloak-.*|@keycloak/.*|keycloak-js", (), (_OAUTH,)),
    # --- OAuth with a user in the loop: libraries that exist to run an
    #     authorization-code flow. These gate V10, so they set both flags.
    (r"next-auth|@auth/.*|passport-(google|github|facebook|twitter|microsoft|azure-ad|"
     r"apple|discord|gitlab|slack|linkedin|okta|auth0|openidconnect|oauth2)[\w-]*|"
     r"django-allauth|social-auth-.*|python-social-auth|flask-dance|"
     r"google-auth-oauthlib|mozilla-django-oidc|@azure/msal-browser|"
     r"@azure/msal-react|oidc-client|oidc-client-ts|react-oidc-context|"
     r"@react-oauth/google|@auth0/auth0-react|@auth0/auth0-spa-js|"
     r"@auth0/nextjs-auth0|@okta/okta-auth-js|@okta/okta-react|"
     r"react-native-app-auth|expo-auth-session|github\.com/markbates/goth|"
     r"omniauth.*|(org\.springframework\.boot:)?spring-boot-starter-oauth2-client|"
     r"microsoft\.aspnetcore\.authentication\.(openidconnect|google|facebook|"
     r"microsoftaccount|twitter)|laravel/socialite|league/oauth2-client|"
     r"flutter_appauth|google_sign_in", (), (_OAUTH, _OAUTHI)),
    # --- WebRTC
    (r"simple-peer|peerjs|mediasoup(-client)?|livekit(-client|-server-sdk|-api)?|"
     r"@livekit/.*|twilio-video|agora-rtc-sdk(-ng)?|aiortc|"
     r"github\.com/pion/webrtc(/v\d+)?|janus-gateway|@daily-co/.*|"
     r"react-native-webrtc|flutter_webrtc|openvidu-browser|@100mslive/.*|"
     r"@vonage/client-sdk-video|opentok|@opentok/client|lib-jitsi-meet|"
     r"@jitsi/.*|webrtc-adapter", (), (_RTC,)),
    # --- LLM, agents, MCP, embeddings and vector stores
    (r"openai|@openai/.*|anthropic|@anthropic-ai/.*|langchain.*|@langchain/.*|"
     r"llama-index.*|llama_index|llamaindex|ai|@ai-sdk/.*|ollama|cohere|cohere-ai|"
     r"mistralai|@mistralai/.*|google-generativeai|@google/generative-ai|"
     r"google-genai|@google/genai|vertexai|litellm|groq|groq-sdk|together|"
     r"replicate|huggingface[-_]hub|@huggingface/.*|transformers|"
     r"sentence-transformers|tiktoken|instructor|dspy|dspy-ai|guidance|"
     r"semantic-kernel|microsoft\.semantickernel.*|autogen|pyautogen|crewai|"
     r"haystack-ai|farm-haystack|@modelcontextprotocol/.*|mcp|fastmcp|"
     r"pinecone(-client)?|@pinecone-database/.*|chromadb|weaviate.*|"
     r"qdrant-client|@qdrant/.*|pgvector|faiss(-cpu|-gpu)?|lancedb|"
     r"github\.com/sashabaranov/go-openai|github\.com/openai/openai-go|"
     r"github\.com/anthropics/anthropic-sdk-go|github\.com/tmc/langchaingo|"
     r"ruby-openai|async-openai|openai-php/client|azure\.ai\.openai|"
     r"anthropic\.sdk|dev\.langchain4j.*|langchain4j.*|com\.openai.*|"
     r"spring-ai-.*|org\.springframework\.ai.*|google_generative_ai",
     (), (_LLM,)),
    # --- Mobile
    (r"react-native", ("react-native",), (_MOB, _FE)),
    (r"expo", ("expo", "react-native"), (_MOB, _FE)),
    (r"@capacitor/.*|@ionic/.*|cordova.*|nativescript.*|@nativescript/.*",
     (), (_MOB,)),
    (r"flutter", ("flutter",), (_MOB, _FE)),
]
_DEPENDENCY_RULES_COMPILED = [(re.compile(p), s, f) for p, s, f in DEPENDENCY_RULES]

# ---------------------------------------------------------------------------
# Code signals: (feature, regex). Evidence is the match itself, truncated, never the
# whole line -- a line holding `OPENAI_API_KEY=sk-...` yields "OPENAI_API_KEY".
# No pattern may end in an unbounded `.*`, for the same reason.
# ---------------------------------------------------------------------------
CODE_SIGNALS: list[tuple[str, str]] = [
    # --- API
    (_API, r"@(?:app|router|bp|blueprint|api|api_router|route)\."
           r"(?:get|post|put|patch|delete|route|websocket|api_route)\("),
    (_API, r"\bAPIRouter\(|\burlpatterns\s*=|@api_view\b|"
           r"\((?:APIView|ViewSet|ModelViewSet|GenericAPIView)\)"),
    (_API, r"\bdef lambda_handler\(|\bexports\.handler\s*=|"
           r"\bexport\s+(?:const|async\s+function|function)\s+handler\b"),
    (_API, r"\b(?:app|router|server|fastify|api|routes)\."
           r"(?:get|post|put|patch|delete|all|route)\(\s*['\"`]/"),
    (_API, r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"),
    (_API, r"\bnew ApolloServer\b|\bcreateYoga\(|\bhttp\.createServer\(|"
           r"\bDeno\.serve\(|\bBun\.serve\("),
    (_API, r"@(?:Controller|RestController|RequestMapping|GetMapping|PostMapping|"
           r"PutMapping|DeleteMapping|PatchMapping)\b"),
    (_API, r"\bhttp\.HandleFunc\(|\bhttp\.ListenAndServe\w*\(|\bgrpc\.NewServer\(|"
           r"\.(?:GET|POST|PUT|PATCH|DELETE)\(\s*\"/"),
    (_API, r"\bRails\.application\.routes\.draw\b|"
           r"^\s*(?:get|post|put|patch|delete)\s+['\"]/"),
    (_API, r"\[(?:ApiController|HttpGet|HttpPost|HttpPut|HttpDelete)\b|"
           r"\bapp\.Map(?:Get|Post|Put|Delete|Patch)\("),
    (_API, r"\bRoute::(?:get|post|put|patch|delete|any|match|resource|apiResource)\("),
    (_API, r"#\[(?:get|post|put|delete|patch)\(\"|\bHttpServer::new\b|"
           r"\bRouter::new\(\)"),
    (_API, r"^\s*(?:openapi|swagger)\s*:\s*['\"]?\d|\"(?:openapi|swagger)\"\s*:\s*\"\d|"
           r"\bAWS::Serverless::Function\b|\bAWS::Lambda::Function\b"),
    # --- Frontend (beyond file extensions and dependencies)
    (_FE, r"\bReactDOM\.(?:render|createRoot)\(|\bcreateRoot\(|\bcreateApp\(|"
          r"\bplatformBrowserDynamic\(|\brender_template\(|\bTemplateResponse\("),
    # --- Files
    (_FILES, r"type\s*=\s*[\"']file[\"']|multipart/form-data"),
    (_FILES, r"\brequest\.(?:files|FILES)\b|\bUploadFile\b|\bFileStorage\b|"
             r"\bupload\.(?:single|array|fields|any)\(|\bmulter\(|"
             r"\bFormFile\(|\bParseMultipartForm\(|\bMultipartFile\b|\bIFormFile\b|"
             r"\$_FILES\b|\$request->file\(|\bhas_(?:one|many)_attached\b"),
    (_FILES, r"\b(?:put_object|upload_file|upload_fileobj|generate_presigned_post|"
             r"generate_presigned_url)\(|\bPutObjectCommand\b|\bcreatePresignedPost\(|"
             r"\.storage\.from\([^)]{0,80}\)\.upload\(|"
             r"\buploadBytes(?:Resumable)?\(|\bsend_file\(|\bsend_from_directory\(|"
             r"\bFileResponse\(|\bres\.sendFile\(|\bres\.download\("),
    # --- JWT
    (_JWT, r"\bjwt\.(?:encode|decode|sign|verify)\(|\bjsonwebtoken\b|"
           r"\bjwtVerify\(|\bSignJWT\b|\bcreateRemoteJWKSet\(|\bJwts\.(?:builder|parser)"
           r"|\bJwtBearer\w*|\bJwtSecurityTokenHandler\b|\bParseWithClaims\(|"
           r"\b(?:JWT_SECRET\w*|SIMPLE_JWT|JWT_PRIVATE_KEY|JWT_PUBLIC_KEY)\b|"
           r"\bverifyIdToken\(|\bjwks_uri\b|/\.well-known/jwks\.json|"
           r"\bfrom jose import\b|\bimport jwt\b|\brequire\(['\"]jsonwebtoken['\"]\)"),
    # --- OAuth, any grant
    (_OAUTH, r"\bclient_credentials\b|\bgrant_type\b|/oauth2?/(?:v\d(?:\.\d)?/)?token\b|"
             r"\btoken_endpoint\b|\btoken_uri\b|/\.well-known/openid-configuration|"
             r"\bOAuth2Session\b|\bOAuth2Client\b|\bOAuth2PasswordBearer\b|"
             r"\bOAuth2AuthorizationCodeBearer\b|\"type\"\s*:\s*\"service_account\"|"
             r"\bclient_secret\b|\bclientSecret\b"),
    (_OAUTH, r"\bpassport\.use\(\s*new\s+\w*(?:OAuth|OIDC|OpenID|Google|GitHub|Github|"
             r"Facebook|Twitter|Microsoft|Azure|Apple|Discord|Slack|Okta|Auth0)\w*"
             r"Strategy\b"),
    # --- OAuth with a user in the loop
    (_OAUTHI, r"response_type=code\b|['\"]?response_type['\"]?\s*[:=]\s*['\"]code['\"]|"
              r"\bauthorization_endpoint\b|\bauthorize_url\b|\bauthorization_url\b|"
              r"\bauthorizeUrl\b|\bauthorizationUrl\b|\bAuthCodeURL\(|"
              r"/oauth2?/(?:v\d(?:\.\d)?/)?authorize\b|/authorize\?"),
    (_OAUTHI, r"\bredirect_uri\b|\bredirectUri\b|\bcallbackURL\b|"
              r"/(?:auth|oauth2?|login)/[\w:\[\]-]{1,40}/callback\b|"
              r"/(?:oauth2?|auth)/callback\b|/api/auth/callback\b"),
    (_OAUTHI, r"\bcode_verifier\b|\bcode_challenge\b|\bcodeVerifier\b|"
              r"\bcodeChallenge\b|\bPKCE\b"),
    (_OAUTHI, r"\bsignIn\(\s*['\"](?:google|github|azure-ad|azure-ad-b2c|auth0|okta|"
              r"keycloak|cognito|discord|apple|facebook|twitter|gitlab|slack|"
              r"linkedin|microsoft-entra-id)['\"]|"
              r"\bsignInWith(?:OAuth|Popup|Redirect|IdToken)\(|"
              r"\b(?:Google|GitHub|Github|Auth0|Okta|AzureAD|AzureADB2C|Keycloak|"
              r"Cognito|Discord|Apple|Facebook|Twitter|GitLab|Slack|LinkedIn)"
              r"Provider\(|\bNextAuth\("),
    (_OAUTHI, r"\bauthorize_redirect\(|\bauthorize_access_token\(|"
              r"\bexchangeCodeForSession\(|\boauth2Login\(|\bAddOpenIdConnect\(|"
              r"\bAddGoogle\(|\bAddMicrosoftAccount\(|\bSocialite::driver\(|"
              r"\bomniauth\b|\bOmniAuth\b|\bflow\.fetch_token\(|"
              r"\bInstalledAppFlow\b|\bFlow\.from_client_secrets_file\("),
    # --- WebRTC
    (_RTC, r"\bRTCPeerConnection\b|\bRTCSessionDescription\b|\bRTCIceCandidate\b|"
           r"\bcreateDataChannel\(|\baddIceCandidate\(|\biceServers\b|"
           r"\bgetUserMedia\(|\bgetDisplayMedia\(|\bSimplePeer\b|\bnew Peer\(|"
           r"\bmediasoup\b|\bLiveKitRoom\b|\blivekit\b|\bTwilio\.Video\b|"
           r"\btwilio-video\b|\bAgoraRTC\b|\baiortc\b|pion/webrtc|"
           r"['\"]turns?:[\w.-]+|['\"]stun:[\w.-]+"),
    # --- LLM
    (_LLM, r"\bfrom openai import\b|\bimport openai\b|\bnew OpenAI\(|\bOpenAI\(\)|"
           r"\bAzureOpenAI\(|\bfrom anthropic import\b|\bimport anthropic\b|"
           r"\bnew Anthropic\(|\bAnthropic\(\)|@anthropic-ai/sdk|['\"]openai['\"]\)|"
           r"from ['\"]openai['\"]|\bchat\.completions\.create\(|"
           r"\bresponses\.create\(\s*model|\bChatOpenAI\b|\bChatAnthropic\b|"
           r"\bfrom langchain\w*\b|\bfrom llama_index\b|\bgenerateText\(|"
           r"\bstreamText\(|\bgenerateObject\(|\bimport ollama\b|\bollama\.chat\(|"
           r"\bembeddings\.create\(|\bcreateEmbedding\(|\bGenerativeModel\("),
    (_LLM, r"@modelcontextprotocol/sdk|\bMcpServer\(|\bFastMCP\(|\bfrom mcp\b|"
           r"@mcp\.tool\b|\bserver\.tool\(|\bserver\.registerTool\("),
    (_LLM, r"\bapi\.openai\.com\b|\bapi\.anthropic\.com\b|"
           r"\bgenerativelanguage\.googleapis\.com\b|\bopenai\.azure\.com\b|"
           r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY_LLM|"
           r"MISTRAL_API_KEY|COHERE_API_KEY|GROQ_API_KEY|OLLAMA_HOST)\b"),
    # --- Mobile (content side; most mobile signals are file paths, below)
    (_MOB, r"\bcom\.android\.application\b|\bfrom ['\"]react-native['\"]|"
           r"\bimport UIKit\b|\bimport SwiftUI\b|\bpackage:flutter/"),
]
_CODE_SIGNALS_COMPILED = [(f, re.compile(p)) for f, p in CODE_SIGNALS]

# A one-line regex prefilter: a line that matches none of these words cannot match
# any signal, and the per-signal loop is the expensive part of a large repository.
_PREFILTER = re.compile("|".join(f"(?:{p})" for _, p in CODE_SIGNALS))

MANIFEST_NAMES = frozenset({
    "package.json", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "go.mod",
    "Gemfile", "Cargo.toml", "composer.json", "pom.xml", "build.gradle",
    "build.gradle.kts", "pubspec.yaml", "Podfile", "environment.yml",
})
_REQUIREMENTS_RE = re.compile(r"(?:^|/)requirements[^/]*\.(?:txt|in)$|"
                              r"(?:^|/)requirements/[^/]+\.(?:txt|in)$")


def is_manifest(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return (name in MANIFEST_NAMES or name.endswith(".csproj")
            or name.endswith(".fsproj") or bool(_REQUIREMENTS_RE.search(rel)))


# ---------------------------------------------------------------------------
# Manifest parsers. Each takes text and returns dependency names; none raises on
# malformed input, because the repository is untrusted and a parse failure must cost
# precision, not the whole profile.
# ---------------------------------------------------------------------------
_QUOTED_KEY = re.compile(r"\"((?:@[\w.-]+/)?[\w.-]+)\"\s*:")


def deps_package_json(text: str, notes: list[str], rel: str) -> list[str]:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        notes.append(f"{rel} is not valid JSON ({exc}); its dependency names were "
                     "recovered by pattern instead, so read them as approximate.")
        return _QUOTED_KEY.findall(text)
    if not isinstance(doc, dict):
        notes.append(f"{rel} is valid JSON but not an object; no dependencies read.")
        return []
    names: list[str] = []
    for key in ("dependencies", "devDependencies", "peerDependencies",
                "optionalDependencies"):
        block = doc.get(key)
        if isinstance(block, dict):
            names.extend(str(k) for k in block)
    return names


_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def deps_requirements(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_NAME.match(line)
        if m:
            names.append(m.group(1))
    return names


_TOML_SECTION = re.compile(r"^\s*\[+([^\]]+)\]+\s*$")
_TOML_KEY = re.compile(r"^\s*['\"]?([A-Za-z0-9@][\w.@/-]*)['\"]?\s*=")
_QUOTED_REQ = re.compile(r"['\"]\s*((?:@[\w.-]+/)?[A-Za-z0-9][\w.-]*)"
                         r"\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ]|['\"])")


def deps_toml(text: str) -> list[str]:
    """pyproject.toml, Pipfile and Cargo.toml without tomllib (3.11+ only). Keys under
    any section whose name mentions dependencies or packages, plus every quoted
    requirement-looking string anywhere -- PEP 621 arrays, poetry tables, Pipfile
    [packages] and Cargo [dependencies] all reduce to one of the two."""
    names: list[str] = []
    in_deps = False
    for line in text.splitlines():
        sec = _TOML_SECTION.match(line)
        if sec:
            title = sec.group(1).lower()
            in_deps = "dependencies" in title or title in ("packages", "dev-packages")
            if "dependencies." in title:   # [tool.poetry.dependencies.foo] tables
                names.append(title.rsplit(".", 1)[-1])
            continue
        if in_deps:
            m = _TOML_KEY.match(line)
            if m:
                names.append(m.group(1))
        names.extend(_QUOTED_REQ.findall(line))
    return names


def deps_setup_py(text: str) -> list[str]:
    return _QUOTED_REQ.findall(text)


def deps_go_mod(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        line = line.split("//", 1)[0].strip()
        if line.startswith("require "):
            line = line[len("require "):].strip()
        parts = line.split()
        if len(parts) >= 2 and "." in parts[0] and parts[0] not in ("module", "go"):
            names.append(parts[0])
    return names


_GEM = re.compile(r"^\s*gem\s+['\"]([\w.-]+)['\"]", re.M)
_POD = re.compile(r"^\s*pod\s+['\"]([\w./+-]+)['\"]", re.M)


def deps_composer(text: str, notes: list[str], rel: str) -> list[str]:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        notes.append(f"{rel} is not valid JSON ({exc}); names recovered by pattern.")
        return _QUOTED_KEY.findall(text)
    if not isinstance(doc, dict):
        return []
    names: list[str] = []
    for key in ("require", "require-dev"):
        if isinstance(doc.get(key), dict):
            names.extend(str(k) for k in doc[key])
    return names


_POM_ART = re.compile(r"<(groupId|artifactId)>\s*([\w.-]+)\s*</\1>")
_GRADLE_DEP = re.compile(r"['\"]([\w.-]+):([\w.-]+)(?::[^'\"]*)?['\"]")
_GRADLE_PLUGIN = re.compile(r"id\s*\(?\s*['\"]([\w.-]+)['\"]")
_CSPROJ = re.compile(r"<PackageReference\s+Include\s*=\s*\"([\w.-]+)\"", re.I)
_CSPROJ_SDK = re.compile(r"<Project\s+Sdk\s*=\s*\"([\w.-]+)\"", re.I)


def deps_pom(text: str) -> list[str]:
    names = []
    for _kind, value in _POM_ART.findall(text):
        names.append(value)
    return names


def deps_gradle(text: str) -> list[str]:
    names = []
    for group, artifact in _GRADLE_DEP.findall(text):
        names.extend([f"{group}:{artifact}", artifact, group])
    names.extend(_GRADLE_PLUGIN.findall(text))
    return names


def deps_csproj(text: str) -> list[str]:
    return _CSPROJ.findall(text) + _CSPROJ_SDK.findall(text)


def deps_pubspec(text: str) -> list[str]:
    """Top-level keys under dependencies:/dev_dependencies:, and `flutter` itself
    when the file declares the Flutter SDK -- a plain Dart package does not."""
    names: list[str] = []
    in_deps = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            in_deps = line.split(":", 1)[0].strip() in ("dependencies",
                                                        "dev_dependencies")
            continue
        if in_deps:
            m = re.match(r"^\s{2}([\w-]+)\s*:", line)
            if m:
                names.append(m.group(1))
    if re.search(r"^\s+sdk:\s*flutter\b", text, re.M):
        names.append("flutter")
    return names


def manifest_dependencies(rel: str, text: str, notes: list[str]) -> list[str]:
    name = rel.rsplit("/", 1)[-1]
    if name == "package.json":
        return deps_package_json(text, notes, rel)
    if name == "composer.json":
        return deps_composer(text, notes, rel)
    if _REQUIREMENTS_RE.search(rel):
        return deps_requirements(text)
    if name in ("pyproject.toml", "Pipfile", "Cargo.toml"):
        return deps_toml(text)
    if name in ("setup.py", "setup.cfg"):
        return deps_setup_py(text)
    if name == "environment.yml":
        return [m for m in re.findall(r"^\s*-\s*([A-Za-z0-9][\w.-]*)", text, re.M)]
    if name == "go.mod":
        return deps_go_mod(text)
    if name == "Gemfile":
        return _GEM.findall(text)
    if name == "Podfile":
        return _POD.findall(text)
    if name == "pom.xml":
        return deps_pom(text)
    if name in ("build.gradle", "build.gradle.kts"):
        return deps_gradle(text)
    if name.endswith((".csproj", ".fsproj")):
        return deps_csproj(text)
    if name == "pubspec.yaml":
        return deps_pubspec(text)
    return []


# ---------------------------------------------------------------------------
# Path signals: a file whose presence alone is the evidence.
# ---------------------------------------------------------------------------
def path_signals(rel: str) -> list[tuple[str, str, str]]:
    """(kind, name, description) for one path. kind is "feature" or "stack"."""
    out: list[tuple[str, str, str]] = []
    parts = rel.split("/")
    name = parts[-1]
    lower = name.lower()
    ext = os.path.splitext(lower)[1]
    if name == "AndroidManifest.xml":
        out.append(("feature", _MOB, "Android manifest"))
        out.append(("stack", "android", "Android manifest"))
    if any(p.endswith(".xcodeproj") or p.endswith(".xcworkspace") for p in parts[:-1]):
        out.append(("feature", _MOB, "Xcode project"))
        out.append(("stack", "ios", "Xcode project"))
    if name == "Podfile":
        out.append(("feature", _MOB, "CocoaPods Podfile (iOS/macOS app)"))
    if lower.startswith("capacitor.config.") or name == "ionic.config.json":
        out.append(("feature", _MOB, "Capacitor/Ionic app config"))
    if name == "Info.plist" and "ios" in (p.lower() for p in parts[:-1]):
        out.append(("feature", _MOB, "iOS Info.plist"))
    if ext in (".graphql", ".gql"):
        out.append(("feature", _API, "GraphQL schema"))
    if ext == ".proto":
        out.append(("feature", _API, "protobuf service definition"))
    if re.match(r"(openapi|swagger)[\w.-]*\.(ya?ml|json)$", lower):
        out.append(("feature", _API, "OpenAPI/Swagger document"))
    if name in ("serverless.yml", "serverless.yaml", "serverless.ts"):
        out.append(("feature", _API, "Serverless Framework config"))
    if "/pages/api/" in f"/{rel}":
        out.append(("feature", _API, "Next.js API route"))
    if re.search(r"(^|/)app/(.+/)?route\.(t|j)sx?$", rel):
        out.append(("feature", _API, "Next.js route handler"))
    if rel.startswith("supabase/functions/") or "/supabase/functions/" in rel:
        out.append(("feature", _API, "Supabase edge function"))
    if rel.endswith("supabase/config.toml") or "supabase/migrations/" in rel:
        out.append(("stack", "supabase", "Supabase project"))
        out.append(("feature", _API, "Supabase project: the database is served as an "
                                     "API (PostgREST) and RLS is its authorisation"))
    if name in ("firebase.json", ".firebaserc"):
        out.append(("stack", "firebase", "Firebase project config"))
    if name in ("firestore.rules", "database.rules.json", "storage.rules"):
        out.append(("stack", "firebase", "Firebase security rules"))
        out.append(("feature", _API, "Firebase security rules: clients reach the "
                                     "database directly"))
        if name == "storage.rules":
            out.append(("feature", _FILES, "Firebase Storage rules"))
    if ext in FRONTEND_EXTS and not lower.endswith(".min.html"):
        out.append(("feature", _FE, f"{ext} template/component"))
    if name == "SKILL.md" or ".claude-plugin" in parts[:-1]:
        out.append(("feature", _LLM, "LLM agent skill/plugin definition (prompts that "
                                     "an LLM executes)"))
    return out


# ---------------------------------------------------------------------------
# File listing
# ---------------------------------------------------------------------------
def list_files(root: Path) -> tuple[list[str], str, bool]:
    """(repo-relative paths, source, bounded). git first; a bounded walk otherwise."""
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=str(root), capture_output=True, timeout=60)
        if proc.returncode == 0:
            files = sorted({f.replace("\\", "/") for f in
                            proc.stdout.decode("utf-8", "replace").split("\0") if f})
            if files:
                return files, "git ls-files", False
    except (OSError, subprocess.SubprocessError):
        pass
    files: list[str] = []
    bounded = False
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), str(root))
            files.append(rel.replace("\\", "/"))
            if len(files) >= MAX_WALK_FILES:
                bounded = True
                break
        if bounded:
            break
    return sorted(files), "filesystem walk (no git checkout)", bounded


def skip_reason(rel: str) -> str | None:
    parts = rel.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return "vendored/generated tree"
    if rel.startswith(AUDIT_OUTPUT_PREFIXES):
        return "audit output"
    name = parts[-1]
    if name in LOCKFILES:
        return "lockfile"
    lower = name.lower()
    if ".min." in lower or lower.endswith((".map", "-bundle.js", ".bundle.js")):
        return "minified/generated"
    return None


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------
class Collector:
    def __init__(self) -> None:
        self.features: dict[str, list[str]] = {f: [] for f in FEATURE_FLAGS}
        self.test_only: dict[str, list[str]] = {f: [] for f in FEATURE_FLAGS}
        self.stacks: dict[str, list[str]] = {}

    @staticmethod
    def _add(bucket: list[str], item: str) -> None:
        if len(bucket) < EVIDENCE_CAP and item not in bucket:
            bucket.append(item)

    def feature(self, flag: str, item: str) -> None:
        self._add(self.features[flag], item)

    def stack(self, name: str, item: str) -> None:
        self._add(self.stacks.setdefault(name, []), item)


# Tests and fixtures are not the application's surface. On this skill's own repository
# the detector's test file -- full of deliberate RTCPeerConnection and jsonwebtoken
# strings -- raised has_webrtc, has_jwt and has_files, and because a profile can only
# ADD flags, every one of those would have dispatched a chapter (a sonnet or opus unit)
# against a feature the product does not have, with no way for the orchestrator to
# take it back. Code signals found only under test paths are therefore reported as
# `test_only_evidence` and do not set `detected`. Manifest dependencies still count.
_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|fixtures?|testdata|test-data|"
    r"e2e|cypress|mocks?)/|(?:^|/)test_[^/]+\.py$|_test\.(?:py|go|rb)$|"
    r"\.(?:test|spec)\.[cm]?[jt]sx?$|_spec\.rb$|Tests?\.(?:cs|java|kt)$")


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


def _match_text(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MATCH_TEXT_CHARS else text[:MATCH_TEXT_CHARS - 3] + "..."


def scan_content(rel: str, text: str, col: Collector) -> int:
    """Run every code signal over one file. Returns the number of over-long lines
    skipped."""
    long_lines = 0
    bucket = col.test_only if is_test_path(rel) else col.features
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE_CHARS:
            long_lines += 1
            continue
        if not _PREFILTER.search(line):
            continue
        for flag, rx in _CODE_SIGNALS_COMPILED:
            if len(bucket[flag]) >= EVIDENCE_CAP:
                continue
            m = rx.search(line)
            if m:
                col._add(bucket[flag], f"{rel}:{lineno}: {_match_text(m.group(0))}")
    return long_lines


def apply_dependencies(rel: str, names: list[str], col: Collector) -> None:
    seen: set[str] = set()
    for raw in names:
        dep = raw.strip().lower()
        if not dep or dep in seen:
            continue
        seen.add(dep)
        for rx, stacks, features in _DEPENDENCY_RULES_COMPILED:
            if rx.fullmatch(dep):
                item = f"{rel}: dependency {raw.strip()}"
                for s in stacks:
                    col.stack(s, item)
                for f in features:
                    col.feature(f, item)


def manifest_stack(rel: str) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    if name == "package.json":
        return "node"
    if name in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg") \
            or _REQUIREMENTS_RE.search(rel):
        return "python"
    return {"go.mod": "go", "Gemfile": "ruby", "Cargo.toml": "rust",
            "composer.json": "php", "pom.xml": "java", "build.gradle": "java",
            "build.gradle.kts": "kotlin", "pubspec.yaml": "dart"}.get(
        name, "dotnet" if name.endswith((".csproj", ".fsproj")) else None)


def detect(root: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    root = root.resolve()
    notes: list[str] = []
    col = Collector()
    files, source, bounded = list_files(root)
    notes.append(f"Files listed by {source}: {len(files)}.")
    if bounded:
        notes.append(f"The filesystem walk stopped at {MAX_WALK_FILES} files; files "
                     "beyond that were not considered at all.")

    self_path = Path(__file__).resolve()
    skipped: dict[str, int] = {}
    candidates: list[str] = []
    ext_counts: dict[str, list[str]] = {}
    for rel in files:
        reason = skip_reason(rel)
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        try:
            if (root / rel).resolve() == self_path:
                skipped["the detector itself"] = skipped.get("the detector itself", 0) + 1
                continue
        except OSError:
            pass
        candidates.append(rel)
        ext = os.path.splitext(rel)[1].lower()
        if ext in LANGUAGE_BY_EXT:
            ext_counts.setdefault(LANGUAGE_BY_EXT[ext], []).append(rel)
        for kind, name, desc in path_signals(rel):
            if kind == "feature":
                col.feature(name, f"{rel}: {desc}")
            else:
                col.stack(name, f"{rel}: {desc}")
    for reason, n in sorted(skipped.items()):
        notes.append(f"Skipped {n} file(s): {reason}.")

    for lang, paths in sorted(ext_counts.items()):
        col.stack(lang, f"{len(paths)} file(s), e.g. {paths[0]}")

    manifests = [r for r in candidates if is_manifest(r)]

    def scannable(rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1]
        ext = os.path.splitext(name)[1].lower()
        if ext in PROSE_EXTS and not _REQUIREMENTS_RE.search(rel):
            return False
        return ext in SCAN_EXTS or name in SCAN_NAMES or name.startswith(".env")

    others = [r for r in candidates if r not in set(manifests) and scannable(r)]
    order = manifests + others

    bytes_read = 0
    files_scanned = 0
    truncated = bounded
    unread_for_budget = 0
    too_large: list[str] = []
    binary = 0
    long_lines = 0
    for idx, rel in enumerate(order):
        path = root / rel
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            too_large.append(rel)
            continue
        if bytes_read + size > max_bytes:
            truncated = True
            unread_for_budget = len(order) - idx
            break
        try:
            data = path.read_bytes()
        except OSError:
            continue
        bytes_read += len(data)
        if b"\0" in data[:8192]:
            binary += 1
            continue
        files_scanned += 1
        text = data.decode("utf-8", "replace")
        if rel in manifests:
            lang = manifest_stack(rel)
            if lang:
                col.stack(lang, f"{rel}: manifest")
            apply_dependencies(rel, manifest_dependencies(rel, text, notes), col)
        long_lines += scan_content(rel, text, col)

    if too_large:
        notes.append(f"{len(too_large)} file(s) over {MAX_FILE_BYTES} bytes were not "
                     "read, e.g. " + ", ".join(too_large[:3]) + ".")
    if binary:
        notes.append(f"{binary} binary file(s) were read and not scanned.")
    if long_lines:
        notes.append(f"{long_lines} line(s) over {MAX_LINE_CHARS} characters were "
                     "skipped as minified or data.")
    if unread_for_budget:
        notes.append(
            f"TRUNCATED: the read budget of {max_bytes} bytes ran out with "
            f"{unread_for_budget} file(s) unread. Manifests are read first, so "
            "dependency evidence is complete, but a feature visible only in the unread "
            "files can be missing from this profile. Do not read an undetected flag "
            "here as 'does not apply' without checking.")
    notes.append("Prose (.md, .rst, .txt, .adoc) is never content-scanned: a feature "
                 "named only in documentation is not detected.")

    # has_oauth_interactive implies has_oauth: V10 needs both, and an interactive
    # flow is by definition an OAuth surface.
    if col.features[_OAUTHI] and not col.features[_OAUTH]:
        col.feature(_OAUTH, "implied by has_oauth_interactive: "
                    + col.features[_OAUTHI][0])

    stacks = [{"name": n, "evidence": ev} for n, ev in sorted(col.stacks.items())]
    features = {f: {"detected": bool(col.features[f]), "evidence": col.features[f],
                    "test_only_evidence": [] if col.features[f] else col.test_only[f]}
                for f in FEATURE_FLAGS}
    test_only = [f for f in FEATURE_FLAGS if features[f]["test_only_evidence"]]
    if test_only:
        notes.append("Seen only in tests or fixtures, so NOT detected: "
                     + ", ".join(test_only) + ". If the inventory shows the application "
                     "itself has one of these, set its flag explicitly.")
    suggested: list[str] = []
    for s in stacks:
        suggested += ["--stack", s["name"]]
    for f in FEATURE_FLAGS:
        if features[f]["detected"]:
            suggested.append("--" + f.replace("_", "-"))

    return {
        "schema_version": SCHEMA_VERSION,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "files_scanned": files_scanned,
        "bytes_read": bytes_read,
        "truncated": truncated,
        "stacks": stacks,
        "features": features,
        "suggested_args": suggested,
        "manifests": manifests,
        "notes": notes,
    }


def summary_lines(profile: dict) -> list[str]:
    lines = [f"{SCRIPT_NAME}: {profile['files_scanned']} file(s), "
             f"{profile['bytes_read']} bytes read under {profile['root']}"
             + (" -- TRUNCATED, see notes" if profile["truncated"] else "")]
    lines.append("  stacks: " + (", ".join(s["name"] for s in profile["stacks"])
                                 or "none detected"))
    for flag in FEATURE_FLAGS:
        entry = profile["features"][flag]
        if entry["detected"]:
            lines.append(f"  {flag:<24}{entry['evidence'][0]}")
    missing = [f for f in FEATURE_FLAGS if not profile["features"][f]["detected"]]
    if missing:
        lines.append("  not detected: " + ", ".join(missing))
    lines.append("  suggested plan_run.py arguments: "
                 + (" ".join(profile["suggested_args"]) or "(none)"))
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Detect the stack and plan_run.py feature flags, with evidence. "
                    "Prints JSON on stdout and a summary on stderr.")
    ap.add_argument("--root", default=".", metavar="PATH",
                    help="Repository to scan (default: the current directory)")
    ap.add_argument("--json-out", default=None, metavar="PATH",
                    help="Also write the profile here, e.g. "
                         "<run_dir>/stack-profile.json, which plan_run.py reads "
                         "by default")
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="N",
                    help=f"Total bytes to read before stopping and marking the "
                         f"profile truncated (default {DEFAULT_MAX_BYTES})")
    args = ap.parse_args(argv)

    root = Path(args.root).expanduser()
    if not root.is_dir():
        print(f"{SCRIPT_NAME}: --root {args.root} is not a directory", file=sys.stderr)
        return 2
    if args.max_bytes < 0:
        print(f"{SCRIPT_NAME}: --max-bytes must not be negative", file=sys.stderr)
        return 2
    out_path = None
    if args.json_out:
        out_path = Path(args.json_out).expanduser()
        if not out_path.parent.is_dir():
            print(f"{SCRIPT_NAME}: the directory for --json-out does not exist: "
                  f"{out_path.parent}", file=sys.stderr)
            return 2

    profile = detect(root, args.max_bytes)
    text = json.dumps(profile, indent=2) + "\n"
    if out_path is not None:
        out_path.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    for line in summary_lines(profile):
        print(line, file=sys.stderr)
    return 0


def cli(argv: list[str] | None = None) -> int:
    """main(), with the two failure modes an orchestrator must not misread.

    An unexpected exception is a defect in the skill; without this wrapper it prints a
    traceback that reads like any other tool's complaint about the repository, and the
    run carries on planning from no profile. SystemExit is not caught: argparse uses
    it for --help and for bad arguments, and both already have their exit codes."""
    try:
        return main(argv)
    except KeyboardInterrupt:
        print(f"{SCRIPT_NAME}: interrupted", file=sys.stderr)
        return 130
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- the whole point
        print(f"{SCRIPT_NAME}: INTERNAL ERROR ({type(exc).__name__}: {exc}). This is a "
              "defect in the security-audit skill, not a finding about the repository. "
              "Stop the run and report this message verbatim.", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return 70


if __name__ == "__main__":
    raise SystemExit(cli())
