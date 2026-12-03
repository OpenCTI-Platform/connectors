from shared.external_import_connector import ExternalImportConnector
from shared.stix_data_provider import StixDataProvider
from shared.config import load_config

from fake_provider.fake_data_provider import FakeDataProvider, FakeProviderSettings

if __name__ == "__main__":
    settings = load_config(settings_class=FakeProviderSettings)
    
    provider: StixDataProvider = FakeDataProvider.from_settings(config=settings)
    
    connector = ExternalImportConnector()
    
    connector.run(provider=provider)