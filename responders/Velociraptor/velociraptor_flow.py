#!/usr/bin/env python3
from cortexutils.responder import Responder
import json
import grpc
import ipaddress
import re
import os
import time
import yaml
import base64
import pyvelociraptor
from pyvelociraptor import api_pb2
from pyvelociraptor import api_pb2_grpc


class Velociraptor(Responder):
  def __init__(self):
    Responder.__init__(self)
    self.configpath = self.get_param('config.velociraptor_client_config', None)
    self.config_content_base64 = self.get_param('config.velociraptor_client_config_content_base64', None)

    # Validate that at least one config parameter is provided
    if not self.configpath and not self.config_content_base64:
      self.error("Either velociraptor_client_config, or velociraptor_client_config_content_base64 must be provided!")

    # Load config from content or file
    if self.config_content_base64:
      # Decode base64 content (preserves newlines)
      try:
        decoded_content = base64.b64decode(self.config_content_base64).decode('utf-8')
        self.config = yaml.load(decoded_content, Loader=yaml.FullLoader)
      except Exception as e:
        self.error(f"Failed to decode base64 config: {str(e)}")
    else:
      self.config = yaml.load(open(self.configpath).read(), Loader=yaml.FullLoader)

    self.artifact = self.get_param('config.velociraptor_artifact', None, 'Artifact missing!')
    self.artifact_args = self.get_param('config.velociraptor_artifact_args', None)
    self.observable_type = self.get_param('data.dataType', None, "Data type is empty")
    self.observable = self.get_param('data.data', None, 'Data missing!')
    self.max_wait = self.get_param('config.query_max_duration', 600)
    self.query = self.get_param('config.velociraptor_query', None)
   
  def run(self):
    Responder.run(self)
    case_id = self.get_param('data._parent')
    creds = grpc.ssl_channel_credentials(
        root_certificates=self.config["ca_certificate"].encode("utf8"),
        private_key=self.config["client_private_key"].encode("utf8"),
        certificate_chain=self.config["client_cert"].encode("utf8")
    )

    options = (('grpc.ssl_target_name_override', "VelociraptorServer",),)

    with grpc.secure_channel(self.config["api_connection_string"],
                             creds, options) as channel:
        stub = api_pb2_grpc.APIStub(channel)

        # The observable goes into the query text: accept only an address or a host name
        if self.observable_type == "ip":
            try:
                address = ipaddress.ip_address(str(self.observable).strip())
            except ValueError:
                self.error("'{}' is not an IP address; nothing was done.".format(self.observable))
            # Match the whole address, with or without a port or brackets around it
            if address.version == 4:
                edge = "[^0-9.]"
            else:
                edge = "[^0-9a-fA-F:.]"
            pattern = "(^|" + edge + ")" + str(address).replace(".", "[.]") + "(" + edge + "|$)"
            client_query = "select client_id from clients() where last_ip =~ '" + pattern + "'"
        elif re.search(r'fqdn|other', self.observable_type):
            hostname = str(self.observable).strip()
            if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,253}[A-Za-z0-9])?", hostname):
                self.error("'{}' is not a plain host name; nothing was done.".format(self.observable))
            client_query = "select client_id from clients(search='host:" + hostname + "')"
        else:
            self.report({'message': "Not a valid data type!" })
            return

        # Query to get client ID
        client_request = api_pb2.VQLCollectorArgs(
            # Setting static max_wait here, because it should not take as long as other queries
            max_wait=60,
            Query=[api_pb2.VQLRequest(
                Name="TheHive-ClientQuery",
                VQL=client_query,
            )])

        client_ids = []
        for client_response in stub.Query(client_request):
          if not client_response.Response:
            continue
          try:
            client_results = json.loads(client_response.Response)
          except ValueError:
            continue
          for row in client_results:
            found = row.get('client_id') if isinstance(row, dict) else None
            if found and found not in client_ids:
              client_ids.append(found)

        if not client_ids:
            self.error("No Velociraptor client matches '{}'; nothing was done.".format(self.observable))
        if len(client_ids) > 1:
            self.error("{} Velociraptor clients match '{}' ({}). Nothing was done. Start the collection from the Velociraptor console on the right client.".format(
                len(client_ids), self.observable, ", ".join(client_ids[:10])))
        global client_id
        client_id = client_ids[0]
        if not re.fullmatch(r"[A-Za-z0-9._-]+", str(client_id)):
            self.error("Unexpected client id returned by Velociraptor; nothing was done.")

        # Free-form query
        freeform_query = self.query  
         
        # Artifact query
        artifact_query = "LET collection <= collect_client(client_id='"+ client_id +"',artifacts=['" + self.artifact + "'], spec=dict()) LET collection_completed <= SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') WHERE FlowId = collection.flow_id  LIMIT 1 SELECT * FROM source(client_id=collection.request.client_id, flow_id=collection.flow_id, artifact=collection_completed.Flow.artifacts_with_results[0])"

        

        request = api_pb2.VQLCollectorArgs(
            max_wait=self.max_wait,
            Query=[api_pb2.VQLRequest(
                Name="TheHive-Query",
                VQL=artifact_query,
            )])

        for response in stub.Query(request):
          try:
            query_results = json.loads(response.Response)
            #flow=list(init_results[0].values())[0]
            self.report({'message': query_results })
          except:
            pass
  def operations(self, raw):
      global client_id
      return [self.build_operation('AddTagToArtifact', tag=client_id)]
      return [self.build_operation('AddTagToCase', tag=client_id)]

if __name__ == '__main__':
  Velociraptor().run()
