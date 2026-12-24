import traceback
from queue import Queue

from logrhythm import (
    LogrhythmConnector,
    LogrhythmList,
    Metrics,
    check_helper,
    fix_loggers,
)
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

if __name__ == "__main__":
    try:
        # fix loggers
        fix_loggers()

        # load and check config
        config = ConnectorSettings()
        # create opencti helper
        helper = OpenCTIConnectorHelper(config=config.to_helper_config())
        helper.connector_logger.info("connector helper initialized")
        check_helper(helper)

        # read config
        ignore_types = config.logrhythm.ignore_types
        logrhythm_url = config.logrhythm.url
        logrhythm_token = config.logrhythm.token.get_secret_value()
        logrhythm_entity = config.logrhythm.entity
        logrhythm_ssl_verify = config.logrhythm.ssl_verify
        logrhythm_list_name = config.logrhythm.list_name

        # additional connector conf
        consumer_count: int = config.connector.consumer_count

        # metrics conf
        enable_prom_metrics: bool = config.metrics.enable
        metrics_port: int = config.metrics.port
        metrics_addr: str = config.metrics.addr

        # create lr_list instance
        lr_list = LogrhythmList(
            logrhythm_url,
            logrhythm_token,
            logrhythm_entity,
            logrhythm_list_name,
            logrhythm_ssl_verify,
        )

        # create queue
        queue = Queue(maxsize=2 * consumer_count)

        # create prom metrics
        if enable_prom_metrics:
            metrics = Metrics(helper.connect_name, metrics_addr, metrics_port)
            helper.connector_logger.info(
                f"starting metrics server on {metrics_addr}:{metrics_port}"
            )
            metrics.start_server()
        else:
            metrics = None

        # create connector and start
        LogrhythmConnector(
            helper,
            lr_list,
            queue,
            ignore_types,
            consumer_count,
            metrics=metrics,
        ).start()
    except Exception:
        traceback.print_exc()
        exit(1)
