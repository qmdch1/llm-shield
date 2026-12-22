# shellcheck shell=sh
# Apache Tomcat: $CATALINA_BASE/bin/setenv.sh, for Java applications that call
# the LLM through Shield. Tomcat is not the proxy: only the outbound LLM call
# changes. Guide: docs/DEPLOYMENT.md#apache-tomcat-and-java-applications

# Read by the OpenAI Java SDK's fromEnv(), and by Spring AI 2.x when no base
# URL is configured. Use your proxy's name, or Shield's own address.
export OPENAI_BASE_URL="https://llm.example.com/v1"

# The API key stays in a file only the Tomcat account can read.
if [ -r "$CATALINA_BASE/conf/shield-api-key" ]; then
    OPENAI_API_KEY="$(cat "$CATALINA_BASE/conf/shield-api-key")"
    export OPENAI_API_KEY
fi

# Private CA: a copy of the JDK's cacerts plus your CA (commands in the guide).
# "changeit" is the JDK's default; a trust store holds certificates only.
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStore=$CATALINA_BASE/conf/shield-truststore.p12"
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStorePassword=changeit"
CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.trustStoreType=PKCS12"

# Only when the server you call requires a client certificate (tls.client_ca).
# The key store holds the private key: give it a password of its own and make
# it readable by the Tomcat account only (other accounts on the host can see
# this password in the process list).
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStore=$CATALINA_BASE/conf/shield-client.p12"
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStorePassword=<key store password>"
# CATALINA_OPTS="$CATALINA_OPTS -Djavax.net.ssl.keyStoreType=PKCS12"

# JDK HttpClient: drop idle connections before Shield does (10 s).
CATALINA_OPTS="$CATALINA_OPTS -Djdk.httpclient.keepalive.timeout=5"
export CATALINA_OPTS
