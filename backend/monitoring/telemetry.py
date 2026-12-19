from prometheus_client import Counter, Gauge

HTTP_REQUESTS = Counter("multiagent_http_requests_total", "HTTP requests handled by MULTIAGENT", ("method", "route", "status"))
DATABASE_SOURCE_AVAILABLE = Gauge("multiagent_database_source_available", "Whether monitored PostgreSQL is currently available")
HOST_SOURCE_AVAILABLE = Gauge("multiagent_host_source_available", "Whether host metrics are currently available")
