"""Base classes of the hunt connectors: search a security platform for OpenCTI hunts.

- InternalHuntConnector: Answers the requests of OpenCTI, whatever the platform
- HuntRequest, HuntRule, HuntPeriod, HuntLimits: What OpenCTI asks
- HuntFinding, HuntExample: What a search found
- HuntSearch, HuntDeadline: The time a search has, and whether it is still wanted
- HuntApiClient: HTTP client bounded by a deadline
- SigmaTranslator: Sigma to the language of the platform (needs `pysigma`)
- HuntError and its subclasses: Failures shown to analysts
"""
