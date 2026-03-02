"""
Dynatrace Extension for Guardicore Aggregator Monitoring
Multi-Console Support with Health Score Calculations
"""

import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
import logging

# Dynatrace Extension SDK imports
from dynatrace_extension import Extension, Status, StatusValue

logger = logging.getLogger(__name__)


class GuardicoreConsole:
    """Represents a Guardicore console connection."""
    
    def __init__(self, url: str, username: str, password: str, 
                 business_unit: Optional[str] = None, 
                 verify_ssl: bool = True, timeout: int = 30):
        self.url = url.rstrip('/')
        self.username = username
        self.password = password
        self.business_unit = business_unit
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        self.token_obtained_at: Optional[datetime] = None
        self.token_expires_at: Optional[datetime] = None
        self.token_ttl_seconds: Optional[int] = None
        
    def authenticate(self) -> bool:
        """Authenticate with the console and get access token."""
        try:
            auth_url = f"{self.url}/api/v3.0/authenticate"
            data = {'username': self.username, 'password': self.password}
            
            # First attempt - follow redirects but check if method changed
            response = self.session.post(
                auth_url, 
                json=data, 
                verify=self.verify_ssl,
                timeout=self.timeout,
                allow_redirects=False  # Don't follow automatically
            )
            
            # If redirected (301, 302, 307, 308), update URL and retry with POST
            if response.status_code in [301, 302, 307, 308]:
                redirect_url = response.headers.get('location')
                if redirect_url:
                    logger.info(f"Redirect detected: {self.url} -> {redirect_url}")
                    
                    # Extract base URL from redirect location
                    if '/api/v3.0/authenticate' in redirect_url:
                        new_base_url = redirect_url.split('/api/v3.0/authenticate')[0]
                        logger.info(f"Updating base URL to: {new_base_url}")
                        self.url = new_base_url
                    
                    # Retry POST to new URL
                    response = self.session.post(
                        redirect_url,
                        json=data,
                        verify=self.verify_ssl,
                        timeout=self.timeout,
                        allow_redirects=False
                    )
            
            if response.status_code == 200:
                token_data = response.json()
                self.access_token = token_data.get('access_token')
                self.refresh_token = token_data.get('refresh_token')
                
                if self.access_token:
                    self.session.headers.update({
                        'Authorization': f'Bearer {self.access_token}'
                    })
                    
                    # --- Token tracking ---
                    self.token_obtained_at = datetime.utcnow()
                    
                    # Extrair TTL do campo 'expires_in' se retornado pela API
                    expires_in = token_data.get('expires_in')
                    if expires_in:
                        self.token_ttl_seconds = int(expires_in)
                        self.token_expires_at = self.token_obtained_at + timedelta(seconds=self.token_ttl_seconds)
                    else:
                        # Tentar decodificar JWT para extrair 'exp'
                        self.token_ttl_seconds = None
                        self.token_expires_at = None
                        try:
                            import base64, json as _json
                            payload_b64 = self.access_token.split('.')[1]
                            payload_b64 += '=' * (4 - len(payload_b64) % 4)
                            payload = _json.loads(base64.b64decode(payload_b64))
                            if 'exp' in payload:
                                self.token_expires_at = datetime.utcfromtimestamp(payload['exp'])
                                self.token_ttl_seconds = int((self.token_expires_at - self.token_obtained_at).total_seconds())
                        except Exception:
                            pass  # Token não é JWT ou não tem 'exp'
                    
                    # Log detalhado do token
                    logger.info(f"Successfully authenticated to {self.url}")
                    logger.debug(f"🔑 Token obtained at: {self.token_obtained_at.strftime('%H:%M:%S')} UTC")
                    if self.token_expires_at:
                        logger.debug(f"⏳ Token expires at: {self.token_expires_at.strftime('%H:%M:%S')} UTC (TTL: {self.token_ttl_seconds}s / {self.token_ttl_seconds/60:.1f}min)")
                    else:
                        logger.debug(f"⏳ Token TTL: unknown (API não retornou expires_in e token não é JWT com 'exp')")
                    logger.debug(f"🔑 Token prefix: {self.access_token[:20]}...")
                    logger.debug(f"🔄 Refresh token: {'present' if self.refresh_token else 'NOT present'}")
                    logger.debug(f"📋 Auth response keys: {list(token_data.keys())}")
                    return True
            
            logger.error(f"Authentication failed for {self.url}: {response.status_code} - {response.text}")
            return False
            
        except Exception as e:
            logger.error(f"Authentication error for {self.url}: {e}")
            return False
    
    def refresh_access_token(self) -> bool:
        """Refresh the access token using refresh token."""
        if not self.refresh_token:
            return False
        
        try:
            refresh_url = f"{self.url}/api/v3.0/authenticate/refresh"
            headers = {'Authorization': f'Bearer {self.refresh_token}'}
            
            response = self.session.post(
                refresh_url,
                headers=headers,
                verify=self.verify_ssl,
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                token_data = response.json()
                self.access_token = token_data.get('access_token')
                self.refresh_token = token_data.get('refresh_token')
                
                self.session.headers.update({
                    'Authorization': f'Bearer {self.access_token}'
                })
                
                # --- Token tracking (mesmo lógico do authenticate) ---
                self.token_obtained_at = datetime.utcnow()
                expires_in = token_data.get('expires_in')
                if expires_in:
                    self.token_ttl_seconds = int(expires_in)
                    self.token_expires_at = self.token_obtained_at + timedelta(seconds=self.token_ttl_seconds)
                else:
                    self.token_ttl_seconds = None
                    self.token_expires_at = None
                    try:
                        import base64, json as _json
                        payload_b64 = self.access_token.split('.')[1]
                        payload_b64 += '=' * (4 - len(payload_b64) % 4)
                        payload = _json.loads(base64.b64decode(payload_b64))
                        if 'exp' in payload:
                            self.token_expires_at = datetime.utcfromtimestamp(payload['exp'])
                            self.token_ttl_seconds = int((self.token_expires_at - self.token_obtained_at).total_seconds())
                    except Exception:
                        pass
                
                logger.info(f"Successfully refreshed token for {self.url}")
                logger.debug(f"🔑 [REFRESH] Token obtained at: {self.token_obtained_at.strftime('%H:%M:%S')} UTC")
                if self.token_expires_at:
                    logger.debug(f"⏳ [REFRESH] Token expires at: {self.token_expires_at.strftime('%H:%M:%S')} UTC (TTL: {self.token_ttl_seconds}s / {self.token_ttl_seconds/60:.1f}min)")
                else:
                    logger.debug(f"⏳ [REFRESH] Token TTL: unknown")
                return True
            
            logger.warning(f"Token refresh returned HTTP {response.status_code} for {self.url}")
            logger.debug(f"Refresh response body: {response.text[:300]}")
            return False
            
        except Exception as e:
            logger.error(f"Token refresh error for {self.url}: {e}")
            return False
    
    def _make_request(self, endpoint: str, method: str = 'GET', **kwargs) -> Optional[requests.Response]:
        """Make an API request with automatic token refresh on 401/403."""
        url = f"{self.url}{endpoint}"
        
        try:
            # Log estado do token ANTES de cada request
            now = datetime.utcnow()
            if self.token_obtained_at:
                age_seconds = int((now - self.token_obtained_at).total_seconds())
                if self.token_expires_at:
                    remaining_seconds = int((self.token_expires_at - now).total_seconds())
                    is_expired = remaining_seconds <= 0
                    logger.debug(f"🔑 [{method}] {url} | Token age: {age_seconds}s | Remaining: {remaining_seconds}s | Expired: {is_expired}")
                else:
                    logger.debug(f"🔑 [{method}] {url} | Token age: {age_seconds}s | TTL: unknown")
            else:
                logger.debug(f"🔑 [{method}] {url} | Token: NOT SET")
            
            response = self.session.request(
                method, 
                url, 
                verify=self.verify_ssl,
                timeout=self.timeout,
                **kwargs
            )
            
            logger.debug(f"Response: HTTP {response.status_code}")
            
            # Log detailed error information for failures
            if response.status_code >= 400:
                logger.error(f"HTTP {response.status_code} for {url}")
                logger.debug(f"Response body: {response.text[:500]}")
                
                if response.status_code == 429:
                    logger.error(f"⚠️ RATE LIMIT (429) detected for {url}")
                    
                    retry_after = response.headers.get('Retry-After')
                    if retry_after:
                        try:
                            retry_seconds = int(retry_after)
                            logger.error(f"🕐 Retry-After: {retry_seconds} seconds ({retry_seconds/60:.1f} minutes)")
                            
                            suggested_interval = max(retry_seconds, self.collection_interval)
                            if suggested_interval > self.collection_interval:
                                logger.warning(f"💡 Suggested: Increase collection_interval to {suggested_interval}s ({suggested_interval/60:.1f} min)")
                        except (ValueError, TypeError):
                            logger.debug(f"Retry-After header format: {retry_after}")
                    
                    logger.debug(f"Rate limit headers: {dict(response.headers)}")
            
            # Tratar 401 e 403 como token expirado
            # Guardicore retorna 403 quando o token expira (não 401)
            if response.status_code in (401, 403):
                logger.warning(f"🔑 HTTP {response.status_code} for {url} - Possible token expiry")
                if self.token_obtained_at:
                    age_seconds = int((datetime.utcnow() - self.token_obtained_at).total_seconds())
                    logger.warning(f"🔑 Token age at failure: {age_seconds}s ({age_seconds/60:.1f}min)")
                    if self.token_expires_at:
                        remaining = int((self.token_expires_at - datetime.utcnow()).total_seconds())
                        logger.warning(f"🔑 Token remaining at failure: {remaining}s (negative = already expired)")
                
                logger.warning(f"Attempting token refresh (trigger: HTTP {response.status_code})...")
                if self.refresh_access_token():
                    logger.info("Token refreshed successfully, retrying request")
                    response = self.session.request(
                        method, 
                        url, 
                        verify=self.verify_ssl,
                        timeout=self.timeout,
                        **kwargs
                    )
                    logger.debug(f"Retry response: HTTP {response.status_code}")
                else:
                    logger.warning("Token refresh failed, attempting full re-authentication")
                    if self.authenticate():
                        logger.info("Re-authentication successful, retrying request")
                        response = self.session.request(
                            method, 
                            url, 
                            verify=self.verify_ssl,
                            timeout=self.timeout,
                            **kwargs
                        )
                        logger.debug(f"Retry response: HTTP {response.status_code}")
                    else:
                        logger.error(f"❌ Full re-authentication FAILED for {self.url}")
            
            return response
            
        except requests.exceptions.Timeout as e:
            logger.error(f"⏱️ Request TIMEOUT for {url}: {e}")
            return None
        except requests.exceptions.ConnectionError as e:
            logger.error(f"🔌 Connection ERROR for {url}: {e}")
            return None
        except Exception as e:
            logger.error(f"❌ Unexpected error for {url}: {e}", exc_info=True)
            return None
    
    def get_system_status(self) -> Optional[Dict[str, Any]]:
        """Get system status from the console."""
        response = self._make_request('/api/v3.0/system-status')
        
        if response and response.status_code == 200:
            return response.json()
        
        # Log detailed error information
        if response:
            logger.error(f"Failed to get system status for {self.url}: HTTP {response.status_code} - {response.text[:200]}")
        else:
            logger.error(f"Failed to get system status for {self.url}: No response (timeout/connection error)")
        
        return None
    
    def get_aggregators(self, offset: int = 0, limit: int = 100) -> Optional[Dict[str, Any]]:
        """Get aggregators information."""
        endpoint = f'/api/v3.0/agent_aggregators?offset={offset}&limit={limit}&sort=hostname'
        headers = {'Accept': 'application/json'}
        
        response = self._make_request(endpoint, headers=headers)
        
        if response and response.status_code == 200:
            return response.json()
        
        logger.error(f"Failed to get aggregators for {self.url}")
        return None
    
    def get_agents(self, offset: int = 0, limit: int = 100) -> Optional[Dict[str, Any]]:
        """Get agents information."""
        endpoint = f'/api/v3.0/agents?offset={offset}&limit={limit}'
        headers = {'Accept': 'application/json'}
        
        response = self._make_request(endpoint, headers=headers)
        
        if response and response.status_code == 200:
            return response.json()
        
        logger.error(f"Failed to get agents for {self.url}")
        return None
    
    def get_all_agents(self) -> List[Dict[str, Any]]:
        """Get all agents, handling pagination."""
        all_agents = []
        offset = 0
        limit = 100
        
        while True:
            data = self.get_agents(offset=offset, limit=limit)
            
            if not data or 'objects' not in data:
                break
            
            agents = data['objects']
            if not agents:
                break
            
            all_agents.extend(agents)
            
            # Check if more pages
            total = data.get('total', 0)
            offset += limit
            
            if offset >= total:
                break
        
        logger.info(f"Retrieved {len(all_agents)} agents from {self.url}")
        return all_agents
    
    def get_all_aggregators(self) -> List[Dict[str, Any]]:
        """Get all aggregators, handling pagination."""
        all_aggregators = []
        offset = 0
        limit = 100
        
        while True:
            data = self.get_aggregators(offset=offset, limit=limit)
            
            if not data or 'objects' not in data:
                break
            
            aggregators = data['objects']
            all_aggregators.extend(aggregators)
            
            # Check if there are more results
            if len(aggregators) < limit:
                break
            
            offset += limit
        
        return all_aggregators

class BusinessUnitMapper:
    """Map environment_customer_name to business_unit."""
    
    DEFAULT_MAPPING = {
        'Claro TI': 'claro_ti',
        'BCC': 'bcc',
        'StarOne': 'starone',
        'Engenharia de Video Onpremise': 'eng_video_onpremise',
        'Engenharia de Video Cloud': 'eng_video_cloud',
        'Engenharia Residencial': 'eng_residencial',
        'Engenharia Fixa / Móvel': 'eng_fixa_movel',
        'Telmex / Embratel Solucções Digitais': 'telmex_embratel'
    }
    
    def __init__(self, custom_mapping: Optional[Dict[str, str]] = None):
        self.mapping = custom_mapping or self.DEFAULT_MAPPING
    
    def map_to_business_unit(self, customer_name: str) -> str:
        """Map environment_customer_name to business_unit."""
        if not customer_name:
            return 'unknown'
        
        # Normalize
        normalized = customer_name.strip().lower()
        
        # Search for match
        for pattern, business_unit in self.mapping.items():
            if pattern.lower() in normalized:
                return business_unit
        
        # Fallback: use normalized customer_name
        return normalized.replace(' ', '_').replace('/', '_').lower()


class GuardicoreExtension(Extension):
    """Dynatrace Extension for Guardicore Monitoring."""
    
    def __init__(self, **kwargs):
        """Constructor - initialize attributes."""
        super().__init__(**kwargs)
        # Initialize ONLY basic attributes
        # ThreadPoolExecutor será criado no initialize() para evitar múltiplas instâncias
        if not hasattr(self, 'consoles'):
            self.consoles: List[GuardicoreConsole] = []
        if not hasattr(self, 'business_unit_mapper'):
            self.business_unit_mapper = None
        if not hasattr(self, 'collection_interval'):
            self.collection_interval = 300  # Default 5 minutes
        if not hasattr(self, '_scheduled'):
            self._scheduled = False  # Flag para evitar múltiplos schedules
    
    def initialize(self):
        """Initialize extension with configuration"""
        self.logger.info("Initializing Guardicore Extension...")
        
        self.consoles: List[GuardicoreConsole] = []
        self.business_unit_mapper = BusinessUnitMapper()
        
        # Create ThreadPoolExecutor ONCE no initialize (não no __init__)
        from concurrent.futures import ThreadPoolExecutor
        self.executor = ThreadPoolExecutor(max_workers=10)
        self.logger.debug("Created ThreadPoolExecutor with 10 workers")
        
        # Get console configurations - works with .get() method
        console_configs = self.activation_config.get("consoles") or []
        
        if not console_configs:
            self.logger.error("No consoles configured")
            return Status(StatusValue.GENERIC_ERROR, "No consoles configured")
        
        self.logger.info(f"Found {len(console_configs)} console configuration(s)")
        
        # Get global settings
        timeout_val = self.activation_config.get("timeout")
        timeout = int(timeout_val) if timeout_val is not None else 30
        
        verify_ssl_val = self.activation_config.get("verify_ssl")
        verify_ssl = verify_ssl_val if verify_ssl_val is not None else True
        
        debug_logging_val = self.activation_config.get("debug_logging")
        debug_logging = debug_logging_val if debug_logging_val is not None else False
        
        # Get collection interval (used by fastCheck)
        collection_interval_val = self.activation_config.get("collection_interval")
        self.collection_interval = int(collection_interval_val) if collection_interval_val is not None else 300
        
        self.logger.info(f"Configuration: timeout={timeout}s, collection_interval={self.collection_interval}s, verify_ssl={verify_ssl}, debug={debug_logging}")
        
        if debug_logging:
            self.logger.setLevel(logging.DEBUG)
            self.logger.debug("Debug logging enabled")
        
        # Initialize consoles
        for i, console_config in enumerate(console_configs, 1):
            enabled = console_config.get('enabled', True)
            if not enabled:
                self.logger.info(f"Console {i} is disabled, skipping...")
                continue
            
            url = console_config.get('url')
            business_unit = console_config.get('business_unit', 'auto')
            
            # Get credentials - vault or direct
            # When using vault, Dynatrace automatically injects username/password
            use_vault = console_config.get('use_credential_vault', False)
            username = console_config.get('username')
            password = console_config.get('password')
            
            if use_vault:
                self.logger.info(f"Console {i}: Using credentials from vault")
            
            if not url or not username or not password:
                self.logger.error(f"Console {i} missing required fields: url={bool(url)}, username={bool(username)}, password={bool(password)}")
                continue
            
            try:
                console = GuardicoreConsole(
                    url=url,
                    username=username,
                    password=password,
                    business_unit=business_unit if business_unit != "auto" else None,
                    verify_ssl=verify_ssl,
                    timeout=timeout
                )
                
                self.logger.info(f"Authenticating console {i}: {url}")
                
                if console.authenticate():
                    self.consoles.append(console)
                    self.logger.info(f"Successfully authenticated console: {url}")
                else:
                    self.logger.error(f"Failed to authenticate console: {url}")
                    
            except Exception as e:
                self.logger.error(f"Error initializing console {i}: {e}", exc_info=True)
        
        if not self.consoles:
            self.logger.error("No consoles successfully authenticated")
            return Status(StatusValue.GENERIC_ERROR, "Failed to authenticate any console")
        
        self.logger.info(f"Successfully initialized {len(self.consoles)} console(s)")
        
        # Agendar execução periódica apenas UMA VEZ
        # Evitar múltiplos schedules se initialize() for chamado novamente
        if not hasattr(self, '_scheduled') or not self._scheduled:
            self._scheduled = True
            self.schedule(self.collect_guardicore_metrics, timedelta(seconds=self.collection_interval))
            self.logger.info(f"Scheduled collection every {self.collection_interval} seconds ({self.collection_interval/60} minutes)")
        else:
            self.logger.warning("Collection already scheduled, skipping duplicate schedule")
        
        return Status(StatusValue.OK)
    
    def query(self):
        """Método query() - NÃO FAZ NADA, pois usamos self.schedule()
        
        Este método é chamado automaticamente pelo Dynatrace Framework,
        mas ignoramos completamente para evitar execução duplicada.
        A coleta real acontece via self.collect_guardicore_metrics() agendado.
        """
        return Status(StatusValue.OK)
    
    def collect_guardicore_metrics(self):
        """Método agendado para coletar métricas de todos os consoles."""
        try:
            self.logger.info(f"========== Starting metric collection for {len(self.consoles)} console(s) ==========")
            self.logger.debug(f"Collection interval configured: {self.collection_interval}s")
            
            # Use ThreadPoolExecutor for parallel collection
            futures = []
            for console in self.consoles:
                self.logger.debug(f"Scheduling collection for console: {console.url}")
                future = self.executor.submit(self._collect_console_metrics, console)
                futures.append(future)
            
            # Wait for all collections to complete
            from concurrent.futures import as_completed
            for future in as_completed(futures):
                try:
                    future.result()  # Raise any exceptions that occurred
                except Exception as e:
                    self.logger.error(f"Error in parallel collection: {e}", exc_info=True)
            
            self.logger.info(f"========== Metric collection completed successfully ==========")
            return Status(StatusValue.OK)
            
        except Exception as e:
            self.logger.error(f"Error during metric collection: {e}", exc_info=True)
            return Status(StatusValue.GENERIC_ERROR, str(e))
    
    def _load_local_config_with_secrets(self) -> Dict[str, Any]:
        """Load configuration from local files with secrets."""
        try:
            import json
            import os
            
            # Try to load activation.json
            activation_path = os.path.join(os.getcwd(), 'activation.json')
            if not os.path.exists(activation_path):
                return {}
            
            with open(activation_path, 'r') as f:
                config = json.load(f)
            
            # Try to load secrets.json
            secrets_path = os.path.join(os.getcwd(), 'secrets.json')
            if os.path.exists(secrets_path):
                with open(secrets_path, 'r') as f:
                    secrets = json.load(f)
                
                # Replace placeholders in config
                config_str = json.dumps(config)
                for key, value in secrets.items():
                    config_str = config_str.replace(f'{{{{{key}}}}}', value)
                config = json.loads(config_str)
            
            return config
        except Exception as e:
            self.logger.warning(f"Failed to load local config: {e}")
            return {}
    
    def calculate_overall_health_score(self, aggregators: List[Dict[str, Any]]) -> float:
        """
        Calculate overall health score (0-100).
        
        Formula:
        - 40%: Percentage of online aggregators
        - 30%: Percentage on latest version
        - 30%: Percentage reporting in last 24h
        """
        if not aggregators:
            return 0.0
        
        total = len(aggregators)
        
        # Count online aggregators (extract status from system_status)
        online = sum(1 for agg in aggregators if self._get_aggregator_status(agg) == 'online')
        online_pct = (online / total) if total > 0 else 0
        
        # Count aggregators on latest version
        versions = [agg.get('version') for agg in aggregators if agg.get('version')]
        if versions:
            latest_version = max(versions)
            latest_count = sum(1 for v in versions if v == latest_version)
            version_pct = (latest_count / total) if total > 0 else 0
        else:
            version_pct = 0
        
        # Count aggregators reporting in last 24h
        now = datetime.utcnow()
        reporting_24h = 0
        
        for agg in aggregators:
            last_seen = agg.get('last_seen')
            if last_seen:
                try:
                    # last_seen is in milliseconds
                    last_seen_dt = datetime.fromtimestamp(last_seen / 1000)
                    if (now - last_seen_dt) < timedelta(hours=24):
                        reporting_24h += 1
                except Exception as e:
                    logger.warning(f"Error parsing last_seen for aggregator: {e}")
        
        reporting_pct = (reporting_24h / total) if total > 0 else 0
        
        # Calculate weighted health score
        health_score = (
            (online_pct * 0.4) +
            (version_pct * 0.3) +
            (reporting_pct * 0.3)
        ) * 100
        
        return round(health_score, 2)

    def calculate_availability_percentage(self, aggregators: List[Dict[str, Any]]) -> float:
        """Calculate percentage of online aggregators."""
        if not aggregators:
            return 0.0
        online = sum(1 for agg in aggregators if self._get_aggregator_status(agg) == 'online')
        return round((online / len(aggregators)) * 100, 2)


    def query(self):
        """Query called by Dynatrace framework.
        
        Se temos scheduling ativo, este método é ignorado para evitar duplicação.
        Dynatrace chama query() automaticamente ~1 minuto, mas queremos controlar via schedule().
        """
        if hasattr(self, '_scheduled') and self._scheduled:
            self.logger.debug("Query called by Dynatrace framework - ignoring (using scheduled collection)")
            return Status(StatusValue.OK)
        
        # Se não tem scheduling, executa normalmente (fallback)
        return self._do_collection()
    
    def _do_collection(self):
        """Executa a coleta de métricas."""
        try:
            self.logger.info(f"========== Starting metric collection for {len(self.consoles)} console(s) ==========")
            self.logger.debug(f"Collection interval configured: {self.collection_interval}s")
            
            # Use ThreadPoolExecutor for parallel collection
            futures = []
            for console in self.consoles:
                self.logger.debug(f"Scheduling collection for console: {console.url}")
                future = self.executor.submit(self._collect_console_metrics, console)
                futures.append(future)
            
            # Wait for all collections to complete
            from concurrent.futures import as_completed
            for future in as_completed(futures):
                try:
                    future.result()  # Raise any exceptions that occurred
                except Exception as e:
                    self.logger.error(f"Error in parallel collection: {e}", exc_info=True)
            
            self.logger.info(f"========== Metric collection completed successfully ==========")
            return Status(StatusValue.OK)
            
        except Exception as e:
            self.logger.error(f"Error during metric collection: {e}", exc_info=True)
            return Status(StatusValue.GENERIC_ERROR, str(e))
    
    def _collect_console_metrics(self, console: GuardicoreConsole):
        """Collect metrics from a single console."""
        try:
            self.logger.info(f">>> Collecting metrics from {console.url}...")
            self.logger.debug(f"Console business_unit: {console.business_unit}, timeout: {console.timeout}s")
            
            # Get system status
            system_status = console.get_system_status()
            
            if not system_status:
                self.logger.warning(f"Could not get system status for {console.url}")
                
                # Report console as unavailable
                failed_dimensions = {
                    'business_unit': console.business_unit or 'unknown',
                    'console_url': console.url,
                    'customer_name': 'unknown',
                    'environment_type': 'unknown',
                    'is_production': 'unknown'
                }
                
                self.report_metric(
                    'guardicore.console.available',
                    0,  # 0 = unavailable
                    dimensions=failed_dimensions
                )
                
                return
            
            self.logger.debug(f"System status retrieved successfully from {console.url}")
            
            # Get aggregators
            aggregators = console.get_all_aggregators()
            
            if not aggregators:
                self.logger.warning(f"No aggregators found for {console.url}")
                return
            
            self.logger.info(f"Found {len(aggregators)} aggregators on {console.url}")
            
            # Get agents to count agents per aggregator
            self.logger.debug(f"Fetching agents from {console.url}...")
            agents = console.get_all_agents()
            self.logger.info(f"Found {len(agents)} agents on {console.url}")
            
            # Count agents per aggregator
            # O relacionamento está em agent.health.<module>.aggregator_component_id
            agents_per_aggregator = {}
            for agent in agents:
                # Tenta extrair aggregator_component_id de qualquer módulo do agent
                health = agent.get('health', {})
                aggregator_component_id = None
                
                # Procura em cada módulo do health por aggregator_component_id
                for module_name, module_data in health.items():
                    if isinstance(module_data, dict):
                        agg_comp_id = module_data.get('aggregator_component_id')
                        if agg_comp_id:
                            aggregator_component_id = agg_comp_id
                            break  # Usa o primeiro que encontrar
                
                if aggregator_component_id:
                    agents_per_aggregator[aggregator_component_id] = \
                        agents_per_aggregator.get(aggregator_component_id, 0) + 1
            
            self.logger.debug(f"Agents distribution: {agents_per_aggregator}")
            
            # Determine business_unit
            business_unit = console.business_unit
            if not business_unit:
                customer_name = system_status.get('environment_customer_name', '')
                business_unit = self.business_unit_mapper.map_to_business_unit(customer_name)
            
            # Common dimensions for console-level metrics
            # NOTE: Console-level metrics (online, offline, healthscore, etc.) should NOT have 'cluster' dimension
            # 'cluster' is only for aggregator-level metrics
            console_dimensions = {
                'business_unit': business_unit,
                'console_url': console.url,
                'customer_name': system_status.get('environment_customer_name', 'unknown'),
                'environment_type': system_status.get('environment_type', 'unknown'),
                'is_production': str(system_status.get('environment_is_production', False)).lower()
            }
            
            # Report console availability
            self.report_metric(
                'guardicore.console.available',
                1,
                dimensions=console_dimensions
            )
            
            # Report console version
            console_version_dims = console_dimensions.copy()
            
            # Extract version number from system_status
            # version can be a dict like {'build': '...', 'version': '51', ...} or a simple value
            version_data = system_status.get('version', {})
            if isinstance(version_data, dict):
                # Extract the 'version' key which contains the number like '51'
                version_number = version_data.get('version', '0')
            else:
                # If it's already a simple value, use it
                version_number = str(version_data)
            
            # Convert to int for metric value
            try:
                version_value = int(version_number)
            except (ValueError, TypeError):
                version_value = 0
                self.logger.warning(f"Could not parse version number from: {version_data}")
            
            console_version_dims['version'] = version_number
            console_version_dims['is_saas'] = str(system_status.get('is_saas', False)).lower()
            
            self.report_metric(
                'guardicore.console.version',
                version_value,  # Now reports 51 instead of 1
                dimensions=console_version_dims
            )
            
            # Calculate and report aggregated metrics
            self._report_aggregated_metrics(aggregators, console_dimensions)
            
            # Report individual aggregator metrics
            self._report_aggregator_metrics(aggregators, console_dimensions, agents_per_aggregator)
            
            self.logger.info(f"Successfully collected metrics from {console.url}: {len(aggregators)} aggregators")
            
        except Exception as e:
            self.logger.error(f"Error collecting metrics from {console.url}: {e}", exc_info=True)
    
    def _report_aggregated_metrics(self, aggregators: List[Dict[str, Any]], 
                                   base_dimensions: Dict[str, str]):
        """Report aggregated metrics for all aggregators.
        
        Reports metrics at TWO levels:
        1. Console-level (base_dimensions only)
        2. Cluster-level (base_dimensions + cluster)
        """
        
        # Count by status (extract status correctly using _get_aggregator_status)
        status_counts = {
            'online': 0,
            'offline': 0,
            'degraded': 0
        }
        
        # Count by cluster and status
        cluster_status_counts = {}  # {cluster: {status: count}}
        cluster_aggregators = {}  # {cluster: [agg1, agg2, ...]}
        
        for agg in aggregators:
            status = self._get_aggregator_status(agg)
            cluster = agg.get('cluster_id', 'unknown')
            
            # Console-level counts
            if status in status_counts:
                status_counts[status] += 1
            
            # Cluster-level counts
            if cluster not in cluster_status_counts:
                cluster_status_counts[cluster] = {'online': 0, 'offline': 0, 'degraded': 0}
                cluster_aggregators[cluster] = []
            
            if status in cluster_status_counts[cluster]:
                cluster_status_counts[cluster][status] += 1
            
            cluster_aggregators[cluster].append(agg)
        
        # === CONSOLE-LEVEL METRICS ===
        # Report total count
        self.report_metric(
            'guardicore.aggregator.total',
            len(aggregators),
            dimensions=base_dimensions
        )
        
        # Report by status
        for status, count in status_counts.items():
            self.report_metric(
                f'guardicore.aggregator.{status}',
                count,
                dimensions=base_dimensions
            )
        
        # === CLUSTER-LEVEL METRICS ===
        for cluster, cluster_aggs in cluster_aggregators.items():
            cluster_dims = base_dimensions.copy()
            cluster_dims['cluster'] = cluster
            
            # Total por cluster
            self.report_metric(
                'guardicore.aggregator.total',
                len(cluster_aggs),
                dimensions=cluster_dims
            )
            
            # Status por cluster
            for status, count in cluster_status_counts[cluster].items():
                self.report_metric(
                    f'guardicore.aggregator.{status}',
                    count,
                    dimensions=cluster_dims
                )
        
        # === HEALTH SCORES ===
        # Calculate console-level health scores
        health_score = self.calculate_overall_health_score(aggregators)
        availability = self.calculate_availability_percentage(aggregators)
        
        # Calculate version compliance and version counts
        versions = [agg.get('version') for agg in aggregators if agg.get('version')]
        if versions:
            latest_version = max(versions)
            version_compliance = round((sum(1 for v in versions if v == latest_version) / len(aggregators)) * 100, 2) if aggregators else 0.0
            
            # Count aggregators per version
            from collections import Counter
            version_counts = Counter(versions)
            for version, count in version_counts.items():
                version_dims = base_dimensions.copy()
                version_dims['version'] = str(version)
                self.report_metric(
                    'guardicore.version.count',
                    count,
                    dimensions=version_dims
                )
        else:
            version_compliance = 0.0
        
        # Calculate health score components
        # Component 1: Status (40%) - percentage of online aggregators
        status_component = (status_counts['online'] / len(aggregators) * 100) if aggregators else 0
        
        # Component 2: Version (30%) - version compliance
        version_component = version_compliance
        
        # Component 3: Reporting (30%) - percentage reporting in last 24h
        now = datetime.utcnow()
        reporting_24h_count = 0
        for agg in aggregators:
            last_seen = agg.get('last_seen')
            if last_seen:
                try:
                    last_seen_dt = datetime.fromtimestamp(last_seen / 1000)
                    if (now - last_seen_dt) < timedelta(hours=24):
                        reporting_24h_count += 1
                except:
                    pass
        reporting_component = (reporting_24h_count / len(aggregators) * 100) if aggregators else 0
        
        # Report overall health score
        self.report_metric(
            'guardicore.healthscore.overall',
            health_score,
            dimensions=base_dimensions
        )
        
        # Report health score components
        self.report_metric(
            'guardicore.healthscore.status',
            round(status_component, 2),
            dimensions=base_dimensions
        )
        
        self.report_metric(
            'guardicore.healthscore.version',
            round(version_component, 2),
            dimensions=base_dimensions
        )
        
        self.report_metric(
            'guardicore.healthscore.reporting',
            round(reporting_component, 2),
            dimensions=base_dimensions
        )
        
        self.report_metric(
            'guardicore.availability.percentage',
            availability,
            dimensions=base_dimensions
        )
        
        # === CLUSTER-LEVEL HEALTH SCORES ===
        for cluster, cluster_aggs in cluster_aggregators.items():
            cluster_dims = base_dimensions.copy()
            cluster_dims['cluster'] = cluster
            
            # Calculate cluster health score
            cluster_health = self.calculate_overall_health_score(cluster_aggs)
            cluster_availability = self.calculate_availability_percentage(cluster_aggs)
            
            # Cluster health components
            cluster_status_component = (cluster_status_counts[cluster]['online'] / len(cluster_aggs) * 100) if cluster_aggs else 0
            
            # Cluster version compliance
            cluster_versions = [agg.get('version') for agg in cluster_aggs if agg.get('version')]
            if cluster_versions:
                cluster_latest_version = max(cluster_versions)
                cluster_version_component = (sum(1 for v in cluster_versions if v == cluster_latest_version) / len(cluster_aggs) * 100) if cluster_aggs else 0
            else:
                cluster_version_component = 0.0
            
            # Cluster reporting component
            cluster_reporting_count = 0
            for agg in cluster_aggs:
                last_seen = agg.get('last_seen')
                if last_seen:
                    try:
                        last_seen_dt = datetime.fromtimestamp(last_seen / 1000)
                        if (now - last_seen_dt) < timedelta(hours=24):
                            cluster_reporting_count += 1
                    except:
                        pass
            cluster_reporting_component = (cluster_reporting_count / len(cluster_aggs) * 100) if cluster_aggs else 0
            
            # Report cluster health scores
            self.report_metric(
                'guardicore.healthscore.overall',
                cluster_health,
                dimensions=cluster_dims
            )
            self.report_metric(
                'guardicore.healthscore.status',
                round(cluster_status_component, 2),
                dimensions=cluster_dims
            )
            self.report_metric(
                'guardicore.healthscore.version',
                round(cluster_version_component, 2),
                dimensions=cluster_dims
            )
            self.report_metric(
                'guardicore.healthscore.reporting',
                round(cluster_reporting_component, 2),
                dimensions=cluster_dims
            )
            self.report_metric(
                'guardicore.availability.percentage',
                cluster_availability,
                dimensions=cluster_dims
            )
        
        # Calculate stale aggregators (>1h without contact)
        # Report in 3 levels: individual, console-aggregated, cluster-aggregated
        now = datetime.utcnow()
        stale_count = 0
        reporting_24h_count = 0
        
        # Count stale by cluster
        cluster_stale_counts = {}  # {cluster: stale_count}
        
        for agg in aggregators:
            last_seen = agg.get('last_seen')
            hostname = agg.get('hostname', 'unknown')
            cluster = agg.get('cluster_id', 'unknown')
            
            if last_seen:
                try:
                    last_seen_dt = datetime.fromtimestamp(last_seen / 1000)
                    time_diff = now - last_seen_dt
                    
                    is_stale = time_diff > timedelta(hours=1)
                    
                    if is_stale:
                        stale_count += 1
                        
                        # Count by cluster
                        if cluster not in cluster_stale_counts:
                            cluster_stale_counts[cluster] = 0
                        cluster_stale_counts[cluster] += 1
                        
                        # Report individual stale aggregator
                        stale_agg_dims = base_dimensions.copy()
                        stale_agg_dims.update({
                            'hostname': hostname,
                            'cluster': cluster,
                            'aggregator': hostname
                        })
                        self.report_metric(
                            'guardicore.aggregator.stale',
                            1,  # 1 = stale
                            dimensions=stale_agg_dims
                        )
                    
                    if time_diff < timedelta(hours=24):
                        reporting_24h_count += 1
                        
                except Exception as e:
                    self.logger.warning(f"Error parsing last_seen for {hostname}: {e}")
        
        # Report stale aggregated metrics
        # Console-level (total stale count)
        self.report_metric(
            'guardicore.aggregator.stale',
            stale_count,
            dimensions=base_dimensions
        )
        
        # Cluster-level (stale count per cluster)
        for cluster, cluster_stale_count in cluster_stale_counts.items():
            cluster_dims = base_dimensions.copy()
            cluster_dims['cluster'] = cluster
            self.report_metric(
                'guardicore.aggregator.stale',
                cluster_stale_count,
                dimensions=cluster_dims
            )
        
        self.report_metric(
            'guardicore.aggregator.reporting_24h',
            reporting_24h_count,
            dimensions=base_dimensions
        )
        
        # Calculate growth rate (new aggregators in last 30 days)
        new_aggregators_30d = 0
        for agg in aggregators:
            first_seen = agg.get('first_seen')
            if first_seen:
                try:
                    first_seen_dt = datetime.fromtimestamp(first_seen / 1000)
                    age_days = (now - first_seen_dt).days
                    if age_days <= 30:
                        new_aggregators_30d += 1
                except:
                    pass
        
        # Growth rate as percentage of total
        growth_rate = (new_aggregators_30d / len(aggregators) * 100) if aggregators else 0.0
        
        self.report_metric(
            'guardicore.growth.rate',
            round(growth_rate, 2),
            dimensions=base_dimensions
        )
    
    def _get_aggregator_status(self, agg: Dict[str, Any]) -> str:
        """
        Extract overall status from display_status and health fields.
        
        Returns:
            'online': Aggregator is operational (UP)
            'offline': Aggregator is down (DOWN, RUNTIME_ERROR)
            'degraded': Aggregator has issues but partially working
            'unknown': No status information available
        """
        # 1. Use display_status (most reliable field)
        display_status = agg.get('display_status', '').upper()
        
        if display_status == 'UP':
            return 'online'
        elif display_status in ['DOWN', 'RUNTIME_ERROR', 'ERROR', 'FAILED']:
            return 'offline'
        elif display_status in ['DEGRADED', 'WARNING', 'PARTIAL']:
            return 'degraded'
        
        # 2. Fallback: use state field
        state = agg.get('state', '').lower()
        if state == 'on':
            return 'online'
        elif state == 'off':
            return 'offline'
        
        # 3. Check if aggregator is missing
        if agg.get('is_missing', False):
            return 'offline'
        
        # 4. Check last_seen to determine if stale
        last_seen = agg.get('last_seen')
        if last_seen:
            try:
                from datetime import datetime, timedelta
                # last_seen is epoch timestamp in milliseconds
                last_seen_dt = datetime.fromtimestamp(last_seen / 1000)
                now = datetime.utcnow()
                
                # If not seen in 24 hours, consider offline
                if (now - last_seen_dt) > timedelta(hours=24):
                    return 'offline'
                # If seen in last 5 minutes, assume online
                elif (now - last_seen_dt) < timedelta(minutes=5):
                    return 'online'
            except:
                pass
        
        return 'unknown'
    
    def _report_aggregator_metrics(self, aggregators: List[Dict[str, Any]], 
                                   base_dimensions: Dict[str, str],
                                   agents_per_aggregator: Dict[str, int] = None):
        """Report individual aggregator metrics."""
        
        if agents_per_aggregator is None:
            agents_per_aggregator = {}
        
        now = datetime.utcnow()
        
        for agg in aggregators:
            hostname = agg.get('hostname', 'unknown')
            # O ID que corresponde ao aggregator_component_id do agent é component_id
            aggregator_component_id = agg.get('component_id', 'unknown')
            
            # Extract status from system_status
            status = self._get_aggregator_status(agg)
            
            # Aggregator dimensions
            agg_dims = base_dimensions.copy()
            agg_dims.update({
                'hostname': hostname,
                'ip_address': agg.get('ip_address', 'unknown'),
                'cluster': agg.get('cluster_id', 'unknown'),  # ← CORRIGIDO: cluster_id
                'status': status,  # ← CORRIGIDO: extraído de system_status
                'version': agg.get('version', 'unknown')
            })
            
            # Report status (use extracted status from dimensions)
            status_value = 1 if status == 'online' else 0
            self.report_metric(
                'guardicore.aggregator.status',
                status_value,
                dimensions=agg_dims
            )
            
            # Report agents count for this aggregator
            agents_count = agents_per_aggregator.get(aggregator_component_id, 0)
            self.report_metric(
                'guardicore.aggregator.agents_count',
                agents_count,
                dimensions=agg_dims
            )
            self.logger.debug(f"Aggregator {hostname} ({aggregator_component_id}): {agents_count} agents")
            
            # Report version
            # Extract version number from aggregator data
            version_data = agg.get('version', {})
            if isinstance(version_data, dict):
                # Extract the 'version' key which contains the number like '51'
                version_number = version_data.get('version', '0')
            else:
                # If it's already a simple value, use it
                version_number = str(version_data)
            
            # Convert to int for metric value
            try:
                version_value = int(version_number)
            except (ValueError, TypeError):
                version_value = 0
                self.logger.warning(f"Could not parse version number from aggregator {hostname}: {version_data}")
            
            # Update dimension with clean version number
            agg_dims['version'] = version_number
            
            self.report_metric(
                'guardicore.aggregator.version',
                version_value,  # Now reports actual version number like 51
                dimensions=agg_dims
            )
            
            # Report latency and last_seen (days ago)
            last_seen = agg.get('last_seen')
            if last_seen:
                try:
                    last_seen_dt = datetime.fromtimestamp(last_seen / 1000)
                    latency_seconds = (now - last_seen_dt).total_seconds()
                    days_since_last_seen = latency_seconds / 86400
                    
                    self.report_metric(
                        'guardicore.aggregator.latency_minutes',
                        latency_seconds / 60,
                        dimensions=agg_dims
                    )
                    
                    self.report_metric(
                        'guardicore.aggregator.last_seen',
                        days_since_last_seen,  # Report as days ago, not timestamp
                        dimensions=agg_dims
                    )
                    
                except Exception as e:
                    self.logger.warning(f"Error processing last_seen for {hostname}: {e}")
            
            # Report aggregator age (days since first seen)
            first_seen = agg.get('first_seen')
            if first_seen:
                try:
                    first_seen_dt = datetime.fromtimestamp(first_seen / 1000)
                    days_ago = (now - first_seen_dt).total_seconds() / 86400
                    
                    self.report_metric(
                        'guardicore.aggregator.age_days',
                        days_ago,
                        dimensions=agg_dims
                    )
                    
                except Exception as e:
                    self.logger.warning(f"Error calculating age for {hostname}: {e}")
    
    def fastcheck(self) -> Status:
        """Fast health check - verify we can connect to Guardicore consoles."""
        try:
            console_configs = self.activation_config.get("consoles") or []
            
            if not console_configs:
                return Status(StatusValue.GENERIC_ERROR, "No consoles configured")
            
            # Test connection to each enabled console
            for i, console_config in enumerate(console_configs, 1):
                enabled = console_config.get('enabled', True)
                if not enabled:
                    continue
                
                url = console_config.get('url')
                
                # Get credentials - vault or direct
                # When using vault, Dynatrace automatically injects username/password
                username = console_config.get('username')
                password = console_config.get('password')
                
                if not url or not username or not password:
                    return Status(StatusValue.GENERIC_ERROR, f"Console {i} missing required fields")
                
                # Create temporary console to test connection
                timeout_val = self.activation_config.get("timeout")
                timeout = int(timeout_val) if timeout_val is not None else 30
                
                verify_ssl_val = self.activation_config.get("verify_ssl")
                verify_ssl = verify_ssl_val if verify_ssl_val is not None else True
                
                try:
                    console = GuardicoreConsole(
                        url=url,
                        username=username,
                        password=password,
                        business_unit=None,
                        verify_ssl=verify_ssl,
                        timeout=timeout
                    )
                    
                    if not console.authenticate():
                        error_msg = f"Could not authenticate to Guardicore console: {url}"
                        self.logger.error(error_msg)
                        return Status(StatusValue.DEVICE_CONNECTION_ERROR, error_msg)
                    
                    self.logger.info(f"Successfully connected to {url}")
                    
                except Exception as e:
                    error_msg = f"Could not connect to Guardicore console {url}: {repr(e)}"
                    self.logger.error(error_msg)
                    return Status(StatusValue.DEVICE_CONNECTION_ERROR, error_msg)
            
            return Status(StatusValue.OK, "This AG can monitor Guardicore")
            
        except Exception as e:
            error_msg = f"Fastcheck failed: {repr(e)}"
            self.logger.error(error_msg)
            return Status(StatusValue.GENERIC_ERROR, error_msg)