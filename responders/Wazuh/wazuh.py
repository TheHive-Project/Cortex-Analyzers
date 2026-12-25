#!/usr/bin/env python3
from cortexutils.responder import Responder
import json
import requests
import ipaddress

class Wazuh(Responder):
   def __init__(self):
       Responder.__init__(self)
       self.wazuh_manager = self.get_param('config.wazuh_manager', None, 'https://localhost:55000')
       self.wazuh_user = self.get_param('config.wazuh_user', None, 'Username missing!')
       self.wazuh_password = self.get_param('config.wazuh_password', None, 'Password missing!')
       self.wazuh_agent_id = self.get_param('data.case.customFields.wazuh_agent_id.string', None, "Agent ID Missing!")
       self.wazuh_alert_id = self.get_param('data.case.customFields.wazuh_alert_id.string', None, "Alert ID Missing!")
       self.wazuh_rule_id = self.get_param('data.case.customFields.wazuh_rule_id.string', None, "Rule ID Missing!")
       self.observable = self.get_param('data.data', None, "Data is empty")
       self.observable_type = self.get_param('data.dataType', None, "Data type is empty")
       # requests checks the server against the CA file of cert_path when one is set
       self.verify = self.get_param('config.verify_ssl', True)
       cert_path = self.get_param('config.cert_path', None)
       if self.verify and cert_path:
           self.verify = cert_path
   
   def run(self):
       Responder.run(self)
       auth = (self.wazuh_user, self.wazuh_password)
       headers = {'Content-Type': 'application/json'}
       # Check observable to ensure valid IP address
       if self.observable_type == "ip":
           try:
               ipaddress.ip_address(self.observable)
           except ValueError:
               self.error({'message': "Not a valid IPv4/IPv6 address!"})
       else: 
           self.error({'message': "Not a valid IPv4/IPv6 address!"})
       # json.dumps escapes the case custom fields, so a quote in one of them cannot add keys to the request
       payload = json.dumps({"command": "firewall-drop.sh", "arguments": ["-", self.observable, self.wazuh_alert_id, self.wazuh_rule_id, self.wazuh_agent_id, "var/log/test.log"], "custom": "True"})
       r = requests.put(self.wazuh_manager + '/active-response/' + self.wazuh_agent_id, headers=headers, data=payload, verify=self.verify, auth=auth)
       if r.status_code == 200:
           self.report({'message': "Added DROP rule for " + self.observable  })
       else:
           self.error(r.status_code)
   
   def operations(self, raw):
      return [self.build_operation('AddTagToCase', tag='Wazuh: Blocked IP')] 

if __name__ == '__main__':
  Wazuh().run()
