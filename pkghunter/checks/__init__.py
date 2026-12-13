from . import lifecycle, dependencies, entropy, credentials, artifact, secrets, metadata

CHECKS = [lifecycle.run, dependencies.run, entropy.run, credentials.run,
          artifact.run, secrets.run, metadata.run]
