"""
This class holds the objects used for exporting information regarding SQLite carving process to CASE format.
Information about the CASE Cyber Ontology can be found at: https://caseontology.org/
"""

import copy
import hashlib
import json
import uuid
from datetime import datetime
from os import path
from typing import Optional

from sqlite_dissect._version import __version__
from sqlite_dissect.utilities import hash_file


def guid_list_to_objects(guids):
    """
    Converts a list of string GUIDs to the object notation with an ID prefix
    """
    if guids is None:
        return []
    else:
        return list(map(lambda g: {"@id": g}, guids))


class CaseExporter(object):
    # Define the formatted logger that is provided by the main.py execution path
    logger = None

    result_guids = []
    
    configuration_guid = ""

    # Defines the initial structure for the CASE export. This will be supplemented with various methods that get called
    # from the main.py execution path.
    case = {
        "@context": {
            "case-investigation": "https://ontology.caseontology.org/case/investigation/",
            "kb": "http://example.org/kb/",
            "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
            "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
            "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
            "uco-configuration": "https://ontology.unifiedcyberontology.org/uco/configuration/",
            "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
            "uco-identity": "https://ontology.unifiedcyberontology.org/uco/identity/",
            "uco-location": "https://ontology.unifiedcyberontology.org/uco/location/",
            "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
            "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
            "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
            "uco-vocabulary": "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
            "xsd": "http://www.w3.org/2001/XMLSchema#"
        },
        "@graph": []
    }
    start_datetime = None
    end_datetime = None

    def __init__(self, logger):
        self.logger = logger
        self.configuration_guid = ("kb:configuration-" + str(uuid.uuid4()))

        # The class-level ``case`` dict is the initial CASE template.  Give each exporter its own deep copy
        # of the graph and its own result GUID list so multiple runs in the same process (for example tests or
        # an embedded API caller) do not accumulate nodes from unrelated reports into a single case.json.
        self.case = copy.deepcopy(CaseExporter.case)
        self.result_guids = []

    def register_options(self, options):
        """
        Adds the command line options provided as the configuration values provided and outputting them in the schema
        defined in the uco-configuration namespace.

        Ontology Source: https://github.com/ucoProject/UCO/blob/master/ontology/uco/configuration/configuration.ttl

        :param options: the dictionary of key => value pairs of configuration options with which the tool was run
        :type options: dict
        """
        configuration_options = []

        # Loop through the list of provided options and add each configuration option to the CASE output
        for option in vars(options):
            if getattr(options, option) is not None and len(str(getattr(options, option))) > 0:
                configuration_options.append({
                    "@id": ("kb:configuration-entry-" + str(uuid.uuid4())),
                    "@type": "uco-configuration:ConfigurationEntry",
                    "uco-configuration:itemName": option,
                    "uco-configuration:itemValue": str(getattr(options, option)),
                    "uco-configuration:itemType": str(type(getattr(options, option)).__name__)
                })

        # Build the configuration wrapper which includes the facet for the configuration
        configuration = {
            "@id": self.configuration_guid,
            "@type": "uco-configuration:Configuration",
            "uco-configuration:configurationEntry": configuration_options
        }

        # Add the configuration object to the in progress CASE object
        self.case['@graph'].append(configuration)

    def _build_hash_facet_entries(self, hashes):
        """
        Build the uco-observable hash facet entries for a mapping of HashName vocabulary values
        (``MD5``, ``SHA1``, ``SHA256``, ``SHA512``) to lowercase or uppercase hex digest strings.
        """
        hash_entries = []
        for hash_method, hash_value in (
            ("MD5", hashes.get("MD5")),
            ("SHA1", hashes.get("SHA1")),
            ("SHA256", hashes.get("SHA256")),
            ("SHA512", hashes.get("SHA512")),
        ):
            if hash_value is None:
                continue
            hash_entries.append({
                "@id": ("kb:" + hash_method.lower() + "-hash-" + str(uuid.uuid4())),
                "@type": "uco-types:Hash",
                "uco-types:hashMethod": {
                    "@type": "uco-vocabulary:HashNameVocab",
                    "@value": hash_method
                },
                "uco-types:hashValue": {
                    "@type": "xsd:hexBinary",
                    "@value": hash_value
                }
            })
        return hash_entries

    def add_observable_file(self, filepath, filetype=None, recorded_filepath=None, verified_metadata=None):
        """
        Adds the file specified in the provided filepath as an ObservableObject in the CASE export. This method handles
        calculation of filesize, extension, MD5 hash, SHA1 hash, and other metadata expected in the Observable TTL spec.

        Ontology source: https://github.com/ucoProject/UCO/blob/master/uco-observable/observable.ttl.

        :param filepath: the path to the file whose bytes are described (and hashed/sized unless
            ``verified_metadata`` is supplied).
        :param filetype: optional observable file type used in the generated ``@id`` prefix.
        :param recorded_filepath: optional absolute path to record as ``uco-observable:filePath`` (and from which
            the file name and extension are derived).  Defaults to the absolute path of ``filepath``.  This is used
            by evidence-lock mode where the parsed/hashed bytes live in a private staging copy but the original
            command-line path must be recorded.
        :param verified_metadata: optional mapping with pre-computed ``size``, ``hashes``
            (``{"MD5": ..., "SHA1": ..., "SHA256": ..., "SHA512": ...}``) and optional ``ctime``/``mtime``/
            ``atime`` epoch values for the verified bytes.  When provided, the filesystem is not re-read for size,
            hashes or times so the CASE metadata always corresponds to the bytes actually parsed.
        """
        if verified_metadata is not None:
            record_path = path.abspath(recorded_filepath if recorded_filepath is not None else filepath)
            file_size = verified_metadata["size"]
            file_hashes = verified_metadata["hashes"]
            ctime = verified_metadata.get("ctime")
            mtime = verified_metadata.get("mtime")
            atime = verified_metadata.get("atime")
            if ctime is None:
                ctime = path.getctime(filepath)
            if mtime is None:
                mtime = path.getmtime(filepath)
            if atime is None:
                atime = path.getatime(filepath)
        elif path.exists(filepath) and path.isfile(filepath):
            # Get the full path we need for reference
            record_path = path.abspath(recorded_filepath) if recorded_filepath else path.abspath(filepath)

            # Parse the file and get the attributes we need
            file_size = path.getsize(filepath)
            file_hashes = {
                "MD5": hash_file(filepath, hashlib.md5()),
                "SHA1": hash_file(filepath, hashlib.sha1()),
                "SHA256": hash_file(filepath, hashlib.sha256()),
                "SHA512": hash_file(filepath, hashlib.sha512()),
            }
            ctime = path.getctime(filepath)
            mtime = path.getmtime(filepath)
            atime = path.getatime(filepath)
        else:
            self.logger.critical('Attempting to add invalid filepath to CASE Observable export: {}'.format(filepath))
            return None

        # Since the extension may take some additional logic checks, compute it out of the main JSON block
        extension = path.splitext(record_path)[1]
        if len(extension) > 0:
            extension = extension[1:]

        # Generate the UUID which will be returned as a reference
        if filetype is None:
            guid = ("kb:" + str(uuid.uuid4()))
        else:
            guid = ("kb:" + filetype + "-" + str(uuid.uuid4()))

        # Parse the file and get the attributes we need
        self.case['@graph'].append({
            "@id": guid,
            "@type": "uco-observable:File",
            "uco-observable:hasChanged": False,
            "uco-core:hasFacet": [
                {
                    "@id": ("kb:file-facet-" + str(uuid.uuid4())),
                    "@type": "uco-observable:FileFacet",
                    "uco-observable:observableCreatedTime": {
                        "@type": "xsd:dateTime",
                        "@value": datetime.fromtimestamp(ctime).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    },
                    "uco-observable:modifiedTime": {
                        "@type": "xsd:dateTime",
                        "@value": datetime.fromtimestamp(mtime).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    },
                    "uco-observable:accessedTime": {
                        "@type": "xsd:dateTime",
                        "@value": datetime.fromtimestamp(atime).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    },
                    "uco-observable:extension": extension,
                    "uco-observable:fileName": path.basename(record_path),
                    "uco-observable:filePath": record_path,
                    "uco-observable:isDirectory": False,
                    "uco-observable:sizeInBytes": file_size
                },
                {
                    "@id": ("kb:content-data-facet-" + str(uuid.uuid4())),
                    "@type": "uco-observable:ContentDataFacet",
                    "uco-observable:hash": self._build_hash_facet_entries(file_hashes)
                }
            ]
        })

        return guid

    def link_observable_relationship(self, source_guid: str, target_guid: str, relationship: str) -> None:
        self.case['@graph'].append({
            "@id": ("kb:export-artifact-relationship-" + str(uuid.uuid4())),
            "@type": "uco-observable:ObservableRelationship",
            "uco-core:source": {
                "@id": source_guid
            },
            "uco-core:target": {
                "@id": target_guid
            },
            "uco-core:kindOfRelationship": {
                "@type": "uco-vocabulary:ObservableObjectRelationshipVocab",
                "@value": relationship
            },
            "uco-core:isDirectional": True
        })

    def add_export_artifacts(self, export_paths: list = None):
        """
        Loops through the list of provided export artifact paths and adds them as observables and links them to the
        original observable artifact
        """
        if export_paths is None:
            export_paths = []

        for export_path in export_paths:
            # Add the observable object and get the GUID for linking
            export_guid = self.add_observable_file(export_path, "export-file")
            # Add the export result GUID to the list to be extracted
            self.result_guids.append(export_guid)

    def generate_provenance_record(self, description: str, guids: list) -> Optional[str]:
        """
        Generates a provenance record for the tool and returns the GUID for the new object
        """

        # Ensure there is at least one GUID else don't add anything
        if len(guids) > 0:
            # Generate the UUID which will be returned as a reference
            guid = ("kb:provenance-record-" + str(uuid.uuid4()))

            record = {
                "@id": guid,
                "@type": "case-investigation:ProvenanceRecord",
                "uco-core:description": description,
                "uco-core:object": guid_list_to_objects(guids)
            }
            self.case['@graph'].append(record)
            return guid
        else:
            return None

    def generate_header(self) -> str:
        """
        Generates the header for the tool and returns the GUID for the ObservableRelationships
        """
        # Generate the UUID which will be returned as a reference
        org_guid = ("kb:sqlite-dissect-" + str(uuid.uuid4()))
        self.case['@graph'].append({
            "@id": org_guid,
            "@type": "uco-identity:Organization",
            "uco-core:name": "DoD Cyber Crime Center (DC3)",
            "uco-core:description": "The DoD Cyber Crime Center (DC3) provides digital and multimedia (D/MM) forensics,"
                                    " specialized cyber training, technical solutions development, and cyber analytics"
                                    " for the following DoD mission areas: cybersecurity (CS) and critical"
                                    " infrastructure protection (CIP); law enforcement and counterintelligence (LE/CI);"
                                    " document and media exploitation (DOMEX), counterterrorism (CT) and safety"
                                    " inquiries."
        })

        # Generate the UUID which will be returned as a reference
        tool_guid = ("kb:sqlite-dissect-" + str(uuid.uuid4()))
        self.case['@graph'].append({
            "@id": tool_guid,
            "@type": "uco-tool:ConfiguredTool",
            "uco-core:name": "SQLite Dissect",
            "uco-core:description": "A SQLite parser with recovery abilities over SQLite databases and their "
                                    "accompanying journal files. https://github.com/dod-cyber-crime-center/sqlite"
                                    "-dissect",
            "uco-tool:toolType": "Extraction",
            "uco-tool:creator": {
                "@id": org_guid
            },
            "uco-configuration:usesConfiguration": {
                "@id": self.configuration_guid
            },
            "uco-tool:version": __version__,
        })

        return tool_guid

    def generate_investigation_action(self, source_guids: list, tool_guid: str):
        """
        Builds the investigative action object as defined in the CASE ontology. This also takes in the start and end
        datetimes from the analysis.

        Ontology source: https://github.com/casework/CASE/blob/master/ontology/investigation/investigation.ttl
        """
        source_provenance_guid = self.generate_provenance_record("SQLite source artifacts", source_guids)
        if source_provenance_guid is not None:
            source_guids.append(source_provenance_guid)
        result_provenance_guid = self.generate_provenance_record("SQLite Dissect output artifacts", self.result_guids)
        if result_provenance_guid is not None:
            self.result_guids.append(result_provenance_guid)

        action = {
            "@id": ("kb:investigative-action" + str(uuid.uuid4())),
            "@type": "case-investigation:InvestigativeAction",
            "uco-action:instrument": guid_list_to_objects([tool_guid]),
            "uco-action:object": guid_list_to_objects(source_guids),
            "uco-action:result": guid_list_to_objects(self.result_guids)
        }

        if self.start_datetime:
            action["uco-action:startTime"] = {
                "@type": "xsd:dateTime",
                "@value": self.start_datetime.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            }
        if self.end_datetime:
            action["uco-action:endTime"] = {
                "@type": "xsd:dateTime",
                "@value": self.end_datetime.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            }
        self.case['@graph'].append(action)

    def export_case_file(self, export_path: str = 'output/case.json'):
        """
        Exports the built CASE object to the path specified in the export_path parameter.
        """

        # Write the CASE export to the filesystem
        with open(export_path, 'w') as f:
            json.dump(self.case, f, ensure_ascii=False, indent=4)
            self.logger.info('CASE formatted file has been exported to {}'.format(export_path))
