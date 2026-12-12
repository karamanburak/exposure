import type { Severity } from "./types";

// What runs behind a door: recognised by image name first, by the container port second.
// `exposed` is how bad it is to have this reachable from the internet, with a reason a developer understands.
export type ServiceKind = {
  id: string;
  label: string;
  exposed: Severity;
  why: string;
  images: RegExp[];
  ports: string[];
};

export const SERVICES: ServiceKind[] = [
  {
    id: "node-inspector",
    label: "Node.js inspector",
    exposed: "critical",
    why: "The inspector protocol has no authentication. Anyone who reaches it can run code inside the container.",
    images: [],
    ports: ["9229", "9230"],
  },
  {
    id: "docker-api",
    label: "Docker Engine API",
    exposed: "critical",
    why: "An open Docker API means full control of the host: start privileged containers, read every volume.",
    images: [/docker:.*dind/, /docker-socket-proxy/],
    ports: ["2375"],
  },
  {
    id: "java-debug",
    label: "Java debugger (JDWP)",
    exposed: "critical",
    why: "JDWP has no authentication and allows arbitrary code execution.",
    images: [],
    ports: ["5005"],
  },
  {
    id: "python-debug",
    label: "Python debugger (debugpy)",
    exposed: "critical",
    why: "debugpy accepts unauthenticated connections and can execute code.",
    images: [],
    ports: ["5678"],
  },
  {
    id: "redis",
    label: "Redis",
    exposed: "high",
    why: "Redis is commonly run without a password; exposed instances are scanned for and abused within hours.",
    images: [/(^|\/)redis(:|$)/, /valkey/, /keydb/],
    ports: ["6379"],
  },
  {
    id: "mongo",
    label: "MongoDB",
    exposed: "high",
    why: "Exposed MongoDB instances are a classic source of data leaks and ransom wipes.",
    images: [/(^|\/)mongo(:|$)/, /mongodb\/mongodb/],
    ports: ["27017"],
  },
  {
    id: "postgres",
    label: "PostgreSQL",
    exposed: "high",
    why: "A database should only be reachable by the application, not by password-guessing bots.",
    images: [/(^|\/)postgres(:|$)/, /postgis/, /timescale/, /pgvector/],
    ports: ["5432"],
  },
  {
    id: "mysql",
    label: "MySQL / MariaDB",
    exposed: "high",
    why: "A database should only be reachable by the application, not by password-guessing bots.",
    images: [/(^|\/)(mysql|mariadb)(:|$)/],
    ports: ["3306"],
  },
  {
    id: "elasticsearch",
    label: "Elasticsearch / OpenSearch",
    exposed: "high",
    why: "Search clusters often run without authentication in development and leak every indexed document.",
    images: [/elasticsearch/, /opensearch/],
    ports: ["9200", "9300"],
  },
  {
    id: "edgedb",
    label: "EdgeDB / Gel",
    exposed: "high",
    why: "A database should only be reachable by the application.",
    images: [/edgedb\/edgedb/, /geldata\/gel/],
    ports: ["5656"],
  },
  {
    id: "mongo-express",
    label: "mongo-express admin UI",
    exposed: "high",
    why: "A web UI with full read/write access to the database.",
    images: [/mongo-express/],
    ports: ["8081"],
  },
  {
    id: "db-admin",
    label: "Database admin UI",
    exposed: "high",
    why: "Adminer, phpMyAdmin and pgAdmin are login pages to your database, an easy brute-force target.",
    images: [/adminer/, /phpmyadmin/, /pgadmin/],
    ports: [],
  },
  {
    id: "rabbitmq-mgmt",
    label: "RabbitMQ management UI",
    exposed: "high",
    why: "The management UI controls queues, users and messages; the default user is guest/guest.",
    images: [/rabbitmq:.*management/],
    ports: ["15672"],
  },
  {
    id: "rabbitmq",
    label: "RabbitMQ (AMQP)",
    exposed: "medium",
    why: "The message broker should only be reachable by your services.",
    images: [/(^|\/)rabbitmq(:|$)/],
    ports: ["5672"],
  },
  {
    id: "grafana",
    label: "Grafana",
    exposed: "medium",
    why: "Dashboards reveal infrastructure details; a default admin password gives full access.",
    images: [/grafana\/grafana/],
    ports: [],
  },
  {
    id: "prometheus",
    label: "Prometheus",
    exposed: "medium",
    why: "Prometheus has no login by default and exposes metrics, targets and internal hostnames.",
    images: [/prom\/prometheus/],
    ports: ["9090"],
  },
  {
    id: "jupyter",
    label: "Jupyter",
    exposed: "critical",
    why: "A notebook server is a remote shell; without a token anyone can run code.",
    images: [/jupyter/],
    ports: ["8888"],
  },
  {
    id: "portainer",
    label: "Portainer",
    exposed: "high",
    why: "Container management UI with control over the Docker host.",
    images: [/portainer/],
    ports: ["9443"],
  },
  {
    id: "minio",
    label: "MinIO",
    exposed: "medium",
    why: "Object storage with a default minioadmin login.",
    images: [/minio\/minio/],
    ports: [],
  },
];

// Images whose job is to be public: reverse proxies and web servers.
export const PROXY_IMAGES = [/caddy/, /(^|\/)nginx/, /traefik/, /haproxy/, /envoy/, /httpd/];

export function identify(image: string | null, targetPort: string): ServiceKind | null {
  const img = (image ?? "").toLowerCase();
  const byPort = SERVICES.find((s) => s.ports.includes(targetPort)) ?? null;
  const byImage = img ? SERVICES.find((s) => s.images.some((re) => re.test(img))) ?? null : null;
  if (!byImage) return byPort;
  if (byPort && byPort !== byImage) {
    // one product, several ports (rabbitmq: AMQP 5672 and the UI 15672): the port tells which part it is
    if (byPort.id.split("-")[0] === byImage.id.split("-")[0]) return byPort;
    // a debugger can be opened in any image
    if (byPort.exposed === "critical" && byPort.images.length === 0) return byPort;
  }
  return byImage;
}

export const isProxyImage = (image: string | null) => PROXY_IMAGES.some((re) => re.test((image ?? "").toLowerCase()));

// Well-known default credentials, by environment variable. Matching is case-insensitive on the value.
export const DEFAULT_CREDENTIALS: { variable: RegExp; values: string[]; service: string }[] = [
  { variable: /^GF_SECURITY_ADMIN_PASSWORD$/, values: ["admin", "grafana", "password"], service: "Grafana" },
  { variable: /^RABBITMQ_DEFAULT_PASS$/, values: ["guest", "rabbitmq", "password"], service: "RabbitMQ" },
  { variable: /^POSTGRES_PASSWORD$/, values: ["postgres", "password", "example", "secret", "admin", "root", "changeme"], service: "PostgreSQL" },
  { variable: /^(MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MARIADB_ROOT_PASSWORD)$/, values: ["root", "password", "example", "secret", "mysql", "admin", "changeme"], service: "MySQL" },
  { variable: /^MONGO_INITDB_ROOT_PASSWORD$/, values: ["example", "password", "root", "mongo", "admin", "secret", "changeme"], service: "MongoDB" },
  { variable: /^ME_CONFIG_BASICAUTH_PASSWORD$/, values: ["pass", "password", "admin"], service: "mongo-express" },
  { variable: /^(MINIO_ROOT_PASSWORD|MINIO_SECRET_KEY)$/, values: ["minioadmin", "password", "changeme"], service: "MinIO" },
  { variable: /^(KEYCLOAK_ADMIN_PASSWORD|KC_BOOTSTRAP_ADMIN_PASSWORD)$/, values: ["admin", "password"], service: "Keycloak" },
  { variable: /^PGADMIN_DEFAULT_PASSWORD$/, values: ["admin", "password", "root"], service: "pgAdmin" },
];

// Settings that switch security off. Value is matched case-insensitively.
export const INSECURE_SETTINGS: { variable: RegExp; values: RegExp; severity: Severity; title: string; why: string; fix: string }[] = [
  {
    variable: /^NODE_TLS_REJECT_UNAUTHORIZED$/,
    values: /^0$/,
    severity: "medium",
    title: "TLS certificate checks disabled for Node.js",
    why: "Every HTTPS request from this process accepts any certificate, so traffic can be intercepted silently.",
    fix: "Remove NODE_TLS_REJECT_UNAUTHORIZED. For a private CA, set NODE_EXTRA_CA_CERTS to its certificate instead.",
  },
  {
    variable: /^(PYTHONHTTPSVERIFY|GIT_SSL_NO_VERIFY|CURL_INSECURE)$/,
    values: /^(0|1|true)$/,
    severity: "medium",
    title: "TLS certificate checks disabled",
    why: "Outgoing HTTPS connections accept any certificate, so traffic can be intercepted silently.",
    fix: "Remove the variable and trust your CA explicitly if you use one.",
  },
  {
    variable: /^(EDGEDB_SERVER_SECURITY|GEL_SERVER_SECURITY)$/,
    values: /^insecure_dev_mode$/,
    severity: "high",
    title: "Database runs in insecure dev mode",
    why: "insecure_dev_mode turns off authentication: anyone who can connect gets full access.",
    fix: "Remove the setting and configure a password (EDGEDB_SERVER_PASSWORD / GEL_SERVER_PASSWORD) from a secret.",
  },
  {
    variable: /^GF_AUTH_ANONYMOUS_ENABLED$/,
    values: /^true$/,
    severity: "medium",
    title: "Grafana allows anonymous access",
    why: "Anyone who reaches Grafana can browse dashboards and query data sources.",
    fix: "Set GF_AUTH_ANONYMOUS_ENABLED=false or remove it.",
  },
  {
    variable: /^xpack\.security\.enabled$/,
    values: /^false$/,
    severity: "high",
    title: "Elasticsearch security disabled",
    why: "Without xpack security every index is readable and writable without a login.",
    fix: "Enable xpack.security and set ELASTIC_PASSWORD from a secret.",
  },
  {
    variable: /^(JUPYTER_TOKEN|NOTEBOOK_TOKEN)$/,
    values: /^$/,
    severity: "critical",
    title: "Jupyter runs without a token",
    why: "An empty token means anyone who reaches the notebook can execute code.",
    fix: "Set a long random JUPYTER_TOKEN from a secret.",
  },
];

/** Debugger flags that listen on every interface. */
export const DEBUGGER_PATTERNS: { re: RegExp; label: string }[] = [
  { re: /--inspect(?:-brk)?(?:=|\s+)(?:0\.0\.0\.0|\[::\]|\*)(?::\d+)?/, label: "Node.js inspector on all interfaces" },
  { re: /debugpy[^\n]*--listen\s+(?:0\.0\.0\.0|\*)(?::\d+)?/, label: "debugpy on all interfaces" },
  { re: /jdwp=[^\s]*address=(?:\*|0\.0\.0\.0):\d+/, label: "Java debugger (JDWP) on all interfaces" },
];
