#!/usr/bin/env python3
#
# mjc@apache.org January 2018
#
# References:
#  https://developers.google.com/gmail/api/reference/rest
#  https://googleapis.github.io/google-api-python-client/docs/dyn/gmail_v1.html
#

# When a new email comes in that is part of an existing thread it
# doesn't contain any tags.  Ideally we want to auto tag it with
# the tags already used on that thread -- it will make it obvious
# which mails need sorting, and for others allow a simple "archive"
# rather than having to remember the thread or search for it.
#
# This might be better as a gmail script so it happens to the inbox
# automatically, or I could run it locally from cron every hour for now

from email.utils import parseaddr
import getpass
import re
import requests
import os
import sys
import time
from optparse import OptionParser

from dotenv import load_dotenv
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
load_dotenv()

############################################################

def connect_to_gmail():
    # Use our refresh token to get a token for this session
    creds = Credentials(token=None, refresh_token=os.getenv('REFRESH_TOKEN'), token_uri="https://oauth2.googleapis.com/token",
                        client_id=os.getenv('CLIENT_ID'), client_secret=os.getenv('CLIENT_SECRET'),
                        scopes=['https://www.googleapis.com/auth/gmail.readonly'],
                        )
    try:
        creds.refresh(Request())
    except RefreshError as e:
        print ("Authentication failed: %s" % e)
        return
    return build('gmail', 'v1', credentials=creds, cache_discovery=False)

# Map of label id -> name, for user labels only (gmail system labels are filtered)
def get_label_names(gmail):
    resp = gmail.users().labels().list(userId='me').execute()
    return {l['id']: l['name'] for l in resp.get('labels', []) if l.get('type') == 'user'}

def get_all_labels(labelnames):
    LABELS = []
    for label in labelnames.values():
        # Ignore anything labelled to ignore
        if ("aaa-ignore" in label or "000-ignore" in label or "/github" in label):
                continue
        LABELS.append(label)
    return LABELS

def parselabels(message, labelnames):
    return [labelnames[i] for i in message.get('labelIds', []) if i in labelnames]

def header(message, name):
    for h in message['payload']['headers']:
        if h['name'].lower() == name.lower():
            return h['value']
    return ""

# Ids of all messages matching a query, following pagination
def search(gmail, **kwargs):
    request = gmail.users().messages().list(userId='me', **kwargs)
    while request is not None:
        resp = request.execute()
        yield from (m['id'] for m in resp.get('messages', []))
        request = gmail.users().messages().list_next(request, resp)

# Fetch all messages (ids and labels) matching a gmail search query
def fetch(gmail, query):
    return [gmail.users().messages().get(userId='me', id=i, format='minimal').execute() for i in search(gmail, q=query)]

# 'threadlabels' will not have quotes, so we don't need to remove them
def label_mail(msg, threadlabels, comment, dryrun):
    if dryrun:
        print ("Dry run: labeling message %s with labels %s" % (msg, threadlabels))
    else:
        for label in threadlabels:
            res = requests.post("http://localhost:5003/reports/add-message", json={
              "report": label,
              "email": msg,
              "user": getpass.getuser(),
              "tool": "autotagger",
              "comment": comment,
            })
            if res.status_code != 200:
                print(res)
                print(res.content)

def parseinbox(verbose, dryrun):
    gmail = connect_to_gmail()
    if (not gmail):
        sys.exit(1)
    if (verbose):
        print ("Got connection")

    labelnames = get_label_names(gmail)

    # Grab a list of messages in the inbox
    alllabels = []
    for inboxid in search(gmail, labelIds=['INBOX']):
        eachmail = gmail.users().messages().get(userId='me', id=inboxid, format='metadata',
                metadataHeaders=['Message-ID', 'Subject', 'From', 'To', 'Cc', 'Reply-To']).execute()
        if eachmail:
            subject = header(eachmail, 'Subject')
            mailfrom = parseaddr(header(eachmail, 'From'))[1]
            replyto = parseaddr(header(eachmail, 'Reply-To'))[1]
            message_id = header(eachmail, 'Message-ID')
            thread = eachmail['threadId']
            msgid = eachmail['id']
            msg = {
                    "mailtime": str(int(eachmail['internalDate']) // 1000),
                    "subj": subject,
                    "from": header(eachmail, 'From'),
                    "to": header(eachmail, 'To'),
                    "cc": header(eachmail, 'Cc'),
                    "reply_to": header(eachmail, 'Reply-To'),
                    "message_id": message_id
            }

            if (verbose):
                print ("** Looking at INBOX msgid %s mail subject: %s" %(msgid, subject))
            labels = parselabels(eachmail, labelnames)
            if len(labels) > 0:
                if (verbose):
                    print ("* This mail is already labelled as %s" % labels)
                continue
            if (verbose):
                print ("* This mail has no labels and has threadid %s" %(thread))

            # Let's squirrel away the huntr useless things
            if (mailfrom == "info@huntr.com" and "until report publication" in subject):
                label = "zzz-admin/huntr"
                label_mail(msg,[label],"huntr",dryrun)
                continue
                
            # Let's squirrel away the nvd cvmap notifications
            if (replyto == "nvd@nist.gov" and "audit has been completed" in subject):
                label = "zzz-non-issue/aaa-nvd"
                label_mail(msg,[label],"nvd",dryrun)
                continue

            # So let's do something clever for github notifications that are not already tagged
            if mailfrom == "notifications@github.com" and not "repository-advisories" in message_id:
                # skip airflow-s notifications so they'll be associated with their
                # respective thread
                match = re.search(r"\[apache\/([^\]]+)", subject)
                if match:
                    project = match.group(1)
                    print ("Found a new GitHub notification for %s (but I can't do anything about it yet)" %(project))
                    # project = re.sub('-','/', project)
                    label = "zzz-github/" + project
                    label_mail(msg,[label],"gh",dryrun)
                    continue
                
            ndata = gmail.users().threads().get(userId='me', id=thread, format='minimal').execute()['messages']
            if (verbose):
                print ("* With the same threadid are ids %s" %([m['id'] for m in ndata]))
            threadlabels = []
            for neachmail in ndata:
                labels = parselabels(neachmail, labelnames)
                threadlabels.extend(x for x in labels if x not in threadlabels)
            if len(threadlabels)>0:
                print ("Labels for mail %s with msgid %s should be %s" %(subject,msgid,threadlabels))
                label_mail(msg,threadlabels,"by thread",dryrun)
                continue
            if (verbose):
                print ("* No labels found on those messages")

            # Okay, let's specially handle CERT VU# stuff
            for match in re.finditer(r"(VU#\d+|#YWH-\S+)", subject):
                certvu = match.group(1)
                if (verbose):
                    print ("** Found CERT VU# on subject line %s" %(certvu))
                ndata = fetch(gmail, 'subject:"%s"' % certvu)
                if (ndata):
                    if (verbose):
                        print ("* With the same subject are ids %s" %([m['id'] for m in ndata]))
                    threadlabels = []
                    for neachmail in ndata:
                        labels = parselabels(neachmail, labelnames)
                        threadlabels.extend(x for x in labels if x not in threadlabels)
                    if len(threadlabels)>0:
                        print ("Labels for mail should be %s" %(threadlabels))
                        label_mail(msg,threadlabels,"vu/ywh",dryrun)
                        continue

            # Nothing found, but are there CVE names in the subject?
            cvelabels = []
            if ("incomplete fix" not in subject.lower() and
                "bypass" not in subject.lower() and
                "fix is incomplete" not in subject.lower() and
                "follow-up to cve" not in subject.lower() and
                "variant of cve" not in subject.lower() and
                "variant on cve" not in subject.lower() and
                "sibling of cve" not in subject.lower() and
                not re.search(r"incomplete cve-\d+-\d+ fix", subject.lower())
                ):
                for match in re.finditer(r"(CVE-\d+-\d+)", subject):
                    ourcve = match.group(1)
                    if (verbose):
                        print ("** Found CVE on subject line: %s" %(ourcve))
                    if (len(alllabels) == 0):
                        alllabels = get_all_labels(labelnames)
                    for label in alllabels:                
                        if ("/"+ourcve in label):
                            cvelabels.append(label)
                    if not cvelabels:
                        ndata = fetch(gmail, f'subject:"{ourcve} reserved for"')
                        if (ndata):
                            for neachmail in ndata:
                                for label in parselabels(neachmail, labelnames):
                                    if label.endswith("/aaa-glasswing"):
                                        cvelabels.append(label)

            if (len(cvelabels)>0):
                if (verbose):
                    print ("** Found threads that match that CVE")
                label_mail(msg,cvelabels,"cve id",dryrun)
                continue                                        

                
############################################################

today = time.time()
parser = OptionParser()

parser.add_option("-v", "--verbose", action="store_true", help="be verbose",dest="verbose")
parser.add_option("-d", "--dry-run", action="store_true", help="dry-run, i.e. don't make changes",dest="dryrun")
(options, args) = parser.parse_args()
parseinbox(options.verbose, options.dryrun)
exit()

