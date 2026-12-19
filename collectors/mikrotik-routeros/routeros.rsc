# RouterOS 7: send logs to the syslog relay (192.0.2.10 here) in BSD syslog format with the topics
# in front of the message, the shape the mikrotik-routeros decoder expects.
/system/logging/action/add name=wazuh target=remote remote=192.0.2.10 remote-port=514 \
    remote-log-format=syslog syslog-time-format=bsd-syslog syslog-facility=local0 add-topics-string=yes
/system/logging/add topics=info action=wazuh
/system/logging/add topics=warning action=wazuh
/system/logging/add topics=error action=wazuh
/system/logging/add topics=critical action=wazuh
/system/logging/add topics=account action=wazuh
