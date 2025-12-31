from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from typing import Dict, List, Tuple
import re

class PIIRedactionService:
    """
    Service to detect and redact PII from text using Microsoft Presidio.
    Supports custom patterns and entity types.
    """
    
    def __init__(self):
        # Initialize Presidio engines
        self.analyzer = AnalyzerEngine()
        self.anonymizer = AnonymizerEngine()
        
        # Define PII entity types to detect
        self.pii_entities = [
            "CREDIT_CARD",
            "CRYPTO",
            "EMAIL_ADDRESS",
            "IBAN_CODE",
            "IP_ADDRESS",
            "PERSON",
            "PHONE_NUMBER",
            "US_SSN",
            "US_PASSPORT",
            "LOCATION",
            "DATE_TIME",
            "MEDICAL_LICENSE",
            "URL"
        ]
        
        # Custom patterns for additional detection
        self.custom_patterns = {
            'ITALIAN_FISCAL_CODE': r'\b[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]\b',
            'ITALIAN_VAT': r'\bIT\d{11}\b',
        }
    
    def detect_pii(self, text: str, language: str = 'en') -> List[Dict]:
        """
        Detect PII entities in text.
        
        Args:
            text: Text to analyze
            language: Language code (default: 'en')
            
        Returns:
            List of detected PII entities with metadata
        """
        # Analyze text for PII
        results = self.analyzer.analyze(
            text=text,
            language=language,
            entities=self.pii_entities
        )
        
        # Add custom pattern detection
        custom_results = self._detect_custom_patterns(text)
        
        # Convert to dict format
        pii_detected = []
        for result in results:
            pii_detected.append({
                'entity_type': result.entity_type,
                'start': result.start,
                'end': result.end,
                'score': result.score,
                'text': text[result.start:result.end]
            })
        
        # Add custom pattern results
        pii_detected.extend(custom_results)
        
        return pii_detected
    
    def _detect_custom_patterns(self, text: str) -> List[Dict]:
        """Detect PII using custom regex patterns."""
        custom_results = []
        
        for entity_type, pattern in self.custom_patterns.items():
            matches = re.finditer(pattern, text)
            for match in matches:
                custom_results.append({
                    'entity_type': entity_type,
                    'start': match.start(),
                    'end': match.end(),
                    'score': 1.0,
                    'text': match.group()
                })
        
        return custom_results
    
    def redact_pii(
        self, 
        text: str, 
        language: str = 'en',
        should_redact: bool = True
    ) -> Tuple[str, List[str], int]:
        """
        Redact PII from text.
        
        Args:
            text: Text to redact
            language: Language code
            should_redact: Whether to actually redact (False for privileged users)
            
        Returns:
            Tuple of (redacted_text, pii_types_found, redaction_count)
        """
        if not should_redact:
            # For privileged users, just detect but don't redact
            pii_detected = self.detect_pii(text, language)
            pii_types = list(set([item['entity_type'] for item in pii_detected]))
            return text, pii_types, 0
        
        # Analyze text
        analyzer_results = self.analyzer.analyze(
            text=text,
            language=language,
            entities=self.pii_entities
        )
        
        # Create custom operators for each entity type
        operators = {}
        for entity_type in self.pii_entities:
            operators[entity_type] = OperatorConfig(
                "replace",
                {"new_value": f"[REDACTED_{entity_type}]"}
            )
        
        # Anonymize the text
        anonymized_result = self.anonymizer.anonymize(
            text=text,
            analyzer_results=analyzer_results,
            operators=operators
        )
        
        redacted_text = anonymized_result.text
        
        # Apply custom pattern redaction
        for entity_type, pattern in self.custom_patterns.items():
            redacted_text = re.sub(
                pattern, 
                f"[REDACTED_{entity_type}]", 
                redacted_text
            )
        
        # Get unique PII types found
        pii_types = list(set([result.entity_type for result in analyzer_results]))
        pii_types.extend(self.custom_patterns.keys())
        
        redaction_count = len(analyzer_results)
        
        return redacted_text, pii_types, redaction_count
    
    def scan_json_response(
        self, 
        data: Dict, 
        should_redact: bool = True,
        language: str = 'en'
    ) -> Tuple[Dict, List[str], int]:
        """
        Recursively scan and redact PII from JSON response.
        
        Args:
            data: Dictionary/JSON data to scan
            should_redact: Whether to redact
            language: Language code
            
        Returns:
            Tuple of (redacted_data, pii_types_found, total_redactions)
        """
        all_pii_types = []
        total_redactions = 0
        
        def process_value(value):
            nonlocal all_pii_types, total_redactions
            
            if isinstance(value, str):
                redacted, pii_types, count = self.redact_pii(
                    value, language, should_redact
                )
                all_pii_types.extend(pii_types)
                total_redactions += count
                return redacted
            elif isinstance(value, dict):
                return {k: process_value(v) for k, v in value.items()}
            elif isinstance(value, list):
                return [process_value(item) for item in value]
            else:
                return value
        
        redacted_data = process_value(data)
        unique_pii_types = list(set(all_pii_types))
        
        return redacted_data, unique_pii_types, total_redactions


# Singleton instance
pii_service = PIIRedactionService()