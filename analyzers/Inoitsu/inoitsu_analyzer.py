#!/usr/bin/env python3
from cortexutils.analyzer import Analyzer
import requests
import re


class InoitsuAnalyzer(Analyzer):
	def __init__(self):
		Analyzer.__init__(self)

	def verify_email_format(self, email):
		email_regex = r'^[\w.+-]+@[\w-]+(\.[\w-]+)+$'
		if(re.search(email_regex,email)):
			return True
		else:
			return False

	def remove_html_tags(self, html):
		regex = re.compile('<.*?>')
		cleantext = re.sub(regex, '', html)
		return cleantext

	def get_field(self, html, label):
		# <b>label:&nbsp;</b>value&nbsp;
		field = re.search('<b>' + label + ':(?:&nbsp;| )*</b>(?:&nbsp;)?(.*?)&nbsp;', html, re.DOTALL)
		return self.remove_html_tags(field.group(1)).strip() if field else ''

	def inoitsu_check(self,email):
		url ="https://www.hotsheet.com/inoitsu/"
		data = {'act' : email, 'accounthide' : 'test', 'submit' : 'Submit'}
		r = requests.post(url, data=data, timeout=10)
		response = r.text
		if 'BREACH DETECTED!' in response:
			result = dict(Email = email, Leaked = True,
			Breached_data = self.get_field(response, 'Summary of Breached Data Found'),
			Critical_data = self.get_field(response, 'Identity Alerts'),
			Total_breaches = int(self.get_field(response, 'Total Breaches')),
			Most_recent_breach = self.get_field(response, 'Most Recent Breach'),
			Exposure_rating = self.get_field(response, 'Relative Exposure Rating'))
			return result
		elif 'No Breaches Found!' in response:
			return dict(Email = email, Leaked = False)
		else:
			self.error('Unexpected answer from Inoitsu.')

	def summary(self, raw):
		taxonomies = []
		level = "info"
		namespace = "Inoitsu"
		predicate = "Compromised"
		leaked = raw.get("Leaked")
		if leaked:
			level = "malicious"
			value = "True"
		else:
			level = "safe"
			value = "False"
		taxonomies.append(
		self.build_taxonomy(level, namespace, predicate, value)
		)
		return {"taxonomies": taxonomies}

	def run(self):
		email = self.get_data()
		if not email:
			self.error('No email given.')
		try:
			if self.verify_email_format(email):
				result = self.inoitsu_check(email)
				self.report(result)
			else:
				self.error('Your input is not an email.')
		except Exception as e:
			self.error(str(e))

if __name__ == "__main__":
	InoitsuAnalyzer().run()
