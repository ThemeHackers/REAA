import os
import json
from typing import Dict, Any, List, Optional
from openai import OpenAI


class ModelManager:
    """Manager for AI model operations and configuration"""

    def __init__(self):
        self.client = OpenAI(
            base_url=os.getenv("API_BASE", "http://localhost:1234/v1"),
            api_key=os.getenv("API_KEY", "lm-studio")
        )
        self.model = os.getenv("MODEL_NAME", "google/gemma-4-e4b")
        self.models_dir = os.path.join(os.path.dirname(__file__), "models")

        if not os.path.exists(self.models_dir):
            os.makedirs(self.models_dir)

        self.current_config = self.load_model_config()

        from webui.active_re_agent import get_active_re_agent
        from webui.orchestrator_agent import get_orchestrator_agent
        from webui.report_agent import get_report_agent

        self.active_re_agent = get_active_re_agent()
        self.orchestrator_agent = get_orchestrator_agent()
        self.report_agent = get_report_agent()
    
    def _get_config_file(self) -> str:
        return os.path.join(self.models_dir, "model_config.json")
    
    def load_model_config(self) -> Dict[str, Any]:
        """Load model configuration from file"""
        config_file = self._get_config_file()
        if os.path.exists(config_file):
            try:
                with open(config_file, 'r') as f:
                    return json.load(f)
            except Exception:
                pass

        return {
            "current_model": os.getenv("MODEL_NAME", "google/gemma-4-e4b"),
            "api_base": os.getenv("API_BASE", "http://localhost:1234/v1"),
            "api_key": os.getenv("API_KEY", "lm-studio"),
            "default_temperature": float(os.getenv("LMSTUDIO_TEMPERATURE", "0.7")),
            "default_max_tokens": int(os.getenv("LMSTUDIO_MAX_TOKENS", "4096"))
        }
    
    def save_model_config(self, config: Dict[str, Any]):
        """Save model configuration to file"""
        config_file = self._get_config_file()
        with open(config_file, 'w') as f:
            json.dump(config, f, indent=2)
        self.current_config = config
    
    def get_available_models(self) -> List[Dict[str, Any]]:
        """Get list of available models from LM Studio or configured defaults"""
        try:
            models_resp = self.client.models.list()
            models = []
            for m in models_resp.data:
                models.append({
                    "name": m.id,
                    "description": f"LM Studio model: {m.id}",
                    "size": "Local",
                    "vram": "Managed by LM Studio"
                })
            if models:
                return models
        except Exception:
            pass
        return [
            {
                "name": self.model,
                "description": f"Active LM Studio model: {self.model}",
                "size": "Local",
                "vram": "~4.97 GiB"
            },
            {
                "name": "mradermacher/llm4decompile-9b-v2-GGUF",
                "description": "LM Studio Decompiler Refiner",
                "size": "GGUF",
                "vram": "Offloaded"
            }
        ]
    
    def get_current_model(self) -> str:
        """Get current active model name"""
        return self.current_config.get("current_model", self.model)
    
    def set_model(self, model_name: str) -> bool:
        """Set the current model and reconfigure OpenAI client"""
        try:
            self.model = model_name
            self.current_config["current_model"] = model_name
            self.save_model_config(self.current_config)

            self.client = OpenAI(
                base_url=self.current_config.get("api_base", "http://localhost:1234/v1"),
                api_key=self.current_config.get("api_key", "lm-studio")
            )

            return True
        except Exception:
            return False
    
    def test_model_connection(self) -> Dict[str, Any]:
        """Test connection to the model API"""
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": "Hello"}],
                max_tokens=10
            )
            
            return {
                "success": True,
                "model": self.model,
                "response": response.choices[0].message.content if response.choices else ""
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def get_model_info(self, model_name: str = None) -> Optional[Dict[str, Any]]:
        """Get information about a specific model (deprecated - returns current model info)"""
        if model_name is None:
            model_name = self.model

        return {
            "name": model_name,
            "description": f"Current model: {model_name}",
            "size": "N/A",
            "vram": "N/A"
        }
    
    def update_api_config(self, api_base: str = None, api_key: str = None) -> bool:
        """Update API configuration"""
        try:
            if api_base:
                self.current_config["api_base"] = api_base
            if api_key:
                self.current_config["api_key"] = api_key
            
            self.save_model_config(self.current_config)
        
            self.client = OpenAI(
                base_url=self.current_config.get("api_base", "http://localhost:1234/v1"),
                api_key=self.current_config.get("api_key", "lm-studio")
            )
            
            return True
        except Exception:
            return False
    
    def chat_completion(self, messages: List[Dict[str, Any]], **kwargs) -> str:
        """Perform a chat completion with the current model"""
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=kwargs.get("temperature", self.current_config.get("default_temperature", 0.7)),
                max_tokens=kwargs.get("max_tokens", self.current_config.get("default_max_tokens", 4096))
            )
            
            return response.choices[0].message.content if response.choices else ""
        except Exception as e:
            raise Exception(f"Chat completion failed: {str(e)}")
    
    def chat_completion_stream(self, messages: List[Dict[str, Any]], **kwargs):
        """Stream chat completion with the current model"""
        try:
            stream = self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=kwargs.get("temperature", self.current_config.get("default_temperature", 0.7)),
                max_tokens=kwargs.get("max_tokens", self.current_config.get("default_max_tokens", 4096)),
                stream=True
            )
            
            for chunk in stream:
                content = chunk.choices[0].delta.content
                if content:
                    yield content
        except Exception as e:
            raise Exception(f"Stream completion failed: {str(e)}")
    
    def get_system_status(self) -> Dict[str, Any]:
        """Get overall system status"""
        connection_test = self.test_model_connection()

        return {
            "current_model": self.get_current_model(),
            "api_base": self.current_config.get("api_base"),
            "connection_status": "connected" if connection_test["success"] else "disconnected",
            "config_file_exists": os.path.exists(self._get_config_file()),
            "agents": {
                "active_re": "available",
                "orchestrator": "available",
                "report": "available"
            }
        }

    def get_active_re_agent(self):
        """Get the Active RE agent instance"""
        return self.active_re_agent

    def get_orchestrator_agent(self):
        """Get the Orchestrator agent instance"""
        return self.orchestrator_agent

    def get_report_agent(self):
        """Get the Report agent instance"""
        return self.report_agent



_model_manager_instance = None

def get_model_manager():
    """Get the singleton ModelManager instance"""
    global _model_manager_instance
    if _model_manager_instance is None:
        _model_manager_instance = ModelManager()
    return _model_manager_instance


class _ModelManagerProxy:
    """Proxy for lazy model manager initialization"""
    def __getattr__(self, name):
        return getattr(get_model_manager(), name)

model_manager = _ModelManagerProxy()
