FROM eclipse-temurin:21
ENV JAVA_OPTS="-Djdk.tls.namedGroups=X25519MLKEM768,x25519" # expect: X25519MLKEM768 observed-resistant, X25519 needs-review
CMD ["java", "-jar", "app.jar"]
