-- Dev only. In real environments the app role password comes from OpenBao.
CREATE ROLE secops_app LOGIN PASSWORD 'secops_app';
CREATE DATABASE keycloak;
CREATE DATABASE langfuse;
