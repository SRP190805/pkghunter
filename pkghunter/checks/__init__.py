from . import lifecycle, dependencies, entropy, credentials

CHECKS = [lifecycle.run, dependencies.run, entropy.run, credentials.run]
