"""
LLM Refiner Module for REAA
Uses llm4decompile model to refine Ghidra pseudo-code
"""
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from pathlib import Path
import ast
import os
import logging
import structlog
from typing import Optional, Dict, Any
import time
import signal
from .config import settings

log = structlog.get_logger()


class TimeoutError(Exception):
    """Custom timeout exception for model generation"""
    pass


class LLMRefiner:
    """Service for refining decompiled code using LLM4Decompile via LM Studio or PyTorch"""

    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize the LLM refiner

        Args:
            model_path: Path/key to the llm4decompile model. If None, uses env var or default
        """
        self.model_path = model_path or getattr(settings, 'LLM4DECOMPILE_MODEL_PATH', 'mradermacher/llm4decompile-9b-v2-GGUF')
        self.backend = getattr(settings, 'LLM4DECOMPILE_BACKEND', 'lmstudio').lower()
        self.api_base = getattr(settings, 'LLM4DECOMPILE_API_BASE', getattr(settings, 'API_BASE', 'http://localhost:1234/v1'))
        self.api_key = getattr(settings, 'API_KEY', 'lm-studio')
        self.lmstudio_client = None
        self.tokenizer = None
        self.model = None
        self.device = None
        self._initialized = False
        self._cpu_fallback = False
    
    def load_model(self) -> bool:
        """
        Load the LLM model or initialize LM Studio client

        Returns:
            bool: True if successful, False otherwise
        """
        if self.backend == "lmstudio":
            try:
                from openai import OpenAI
                self.lmstudio_client = OpenAI(base_url=self.api_base, api_key=self.api_key)
                self.device = "lmstudio"
                self._initialized = True
                log.info(f"LLM refiner initialized using LM Studio backend at {self.api_base} with model {self.model_path}")
                return True
            except Exception as e:
                log.warning(f"Failed to initialize LM Studio client for refiner: {e}, falling back to local PyTorch")

        if not self.model_path:
            log.warning("LLM4DECOMPILE_MODEL_PATH not set, skipping model load")
            return False

        try:
            is_local = Path(self.model_path).exists()

            if is_local:
                log.info(f"Loading LLM refiner model from local path: {self.model_path}")
            else:
                log.info(f"Loading LLM refiner model from HuggingFace: {self.model_path}")

            device_setting = settings.LLM4DECOMPILE_DEVICE.lower()
            if device_setting == "auto":
                self.device = "cuda" if torch.cuda.is_available() else "cpu"
            else:
                self.device = device_setting
            log.info(f"Using device: {self.device}")

            dtype_str = settings.LLM4DECOMPILE_DTYPE.lower()
            dtype_map = {
                "float16": torch.float16,
                "float32": torch.float32,
                "bfloat16": torch.bfloat16,
                "float8": torch.float8_e4m3fn if hasattr(torch, "float8_e4m3fn") else torch.float16,
            }
            requested_dtype = dtype_map.get(dtype_str, torch.float16)
            self.tokenizer = AutoTokenizer.from_pretrained(self.model_path)

         
            candidate_devices = [self.device]
            if self.device == "cuda":
                candidate_devices.append("cpu")

            last_error = None
            self._cpu_fallback = False
            for candidate_device in candidate_devices:
                candidate_dtype = requested_dtype
           
                if candidate_device == "cpu" and candidate_dtype == torch.float16:
                    candidate_dtype = torch.float32

                model_kwargs = {
                    "trust_remote_code": True,
                    "dtype": candidate_dtype,
                }

                if candidate_device == "cuda":
                    model_kwargs["device_map"] = "auto"

                if settings.LLM4DECOMPILE_MAX_MEMORY:
                    model_kwargs["max_memory"] = self._safe_parse_dict_config(
                        settings.LLM4DECOMPILE_MAX_MEMORY,
                        "LLM4DECOMPILE_MAX_MEMORY"
                    )

                if settings.LLM4DECOMPILE_QUANTIZATION:
                    model_kwargs["quantization_config"] = self._safe_parse_dict_config(
                        settings.LLM4DECOMPILE_QUANTIZATION,
                        "LLM4DECOMPILE_QUANTIZATION"
                    )

                try:
                    self.model = AutoModelForCausalLM.from_pretrained(self.model_path, **model_kwargs)
                    self.device = candidate_device
                    break
                except Exception as ex:
                    last_error = ex
                    log.warning(
                        "Failed to load model on candidate device",
                        candidate_device=candidate_device,
                        candidate_dtype=str(candidate_dtype),
                        error=str(ex),
                    )
                    self.model = None

            if self.model is None and last_error is not None:
                raise last_error

         
            if self.device == "cpu" and device_setting != "cpu":
                self._cpu_fallback = True
            
                total_cores = os.cpu_count() or 4
                safe_threads = max(2, total_cores // 2)
                torch.set_num_threads(safe_threads)
                torch.set_num_interop_threads(max(1, safe_threads // 2))
                log.warning(
                    "⚠️  CUDA is NOT available — model loaded on CPU as fallback."
                    " Performance will be significantly slower."
                    f" CPU threads limited to {safe_threads}/{total_cores}"
                    " to prevent system freeze."
                    " Please check your CUDA/GPU driver installation."
                )

            self._initialized = True
            if self._cpu_fallback:
                log.warning(f"LLM refiner loaded on CPU (fallback). CUDA was requested but unavailable.")
            else:
                log.info(f"LLM refiner loaded successfully on {self.device}")
            return True

        except Exception as e:
            log.error(f"Failed to load LLM refiner: {e}")
            self._initialized = False
            return False

    def _safe_parse_dict_config(self, raw_value: str, setting_name: str) -> Dict[str, Any]:
        """Safely parse dict-like settings without code execution."""
        try:
            parsed = ast.literal_eval(raw_value)
        except (SyntaxError, ValueError) as exc:
            raise ValueError(f"{setting_name} must be a valid Python literal dict") from exc

        if not isinstance(parsed, dict):
            raise ValueError(f"{setting_name} must be a dict")
        return parsed
    
    def clean_tokens(self, text: str) -> str:
        """Clean special tokens from model output"""
        text = text.replace("Ġ", " ")
        text = text.replace("Ċ", "\n")
        text = text.replace("ĉ", "\n")
        text = text.replace("Ĥ", "\n\n")
        return text
    
    def refine_pseudo_code(
        self,
        pseudo_code: str,
        max_new_tokens: Optional[int] = None,
        max_retries: int = 3,
        timeout_seconds: int = 300
    ) -> Optional[str]:
        """
        Refine Ghidra pseudo-code to readable C code with retry logic and timeout

        Args:
            pseudo_code: The pseudo-code to refine
            max_new_tokens: Maximum number of tokens to generate (uses settings if None)
            max_retries: Maximum number of retry attempts on failure
            timeout_seconds: Maximum time to wait for model generation

        Returns:
            str: Refined code, or None if refinement failed after all retries
        """
        if not self._initialized:
            log.error("LLM refiner not initialized, attempting to load model...")
            if not self.load_model():
                log.error("Failed to initialize LLM refiner after retry")
                return None

        if not pseudo_code or not pseudo_code.strip():
            log.error("Empty pseudo-code provided")
            return None

        prompt = f"# This is the assembly code:\n{pseudo_code}\n# What is the source code?\n"
        tokens_limit = max_new_tokens or getattr(settings, 'LLM4DECOMPILE_MAX_NEW_TOKENS', 2048)

        if self.backend == "lmstudio" and self.lmstudio_client:
            models_to_try = [self.model_path]
            main_model = getattr(settings, 'MODEL_NAME', None)
            if main_model and main_model != self.model_path:
                models_to_try.append(main_model)

            for attempt in range(max_retries):
                for m in models_to_try:
                    try:
                        log.info(f"Refining with LM Studio model '{m}' (attempt {attempt + 1}/{max_retries})")
                        response = self.lmstudio_client.chat.completions.create(
                            model=m,
                            messages=[
                                {
                                    "role": "system",
                                    "content": "You are an expert reverse engineering assistant specialized in decompiling binary assembly into readable, clean C code. Output only the refined C source code."
                                },
                                {"role": "user", "content": prompt}
                            ],
                            max_tokens=tokens_limit,
                            temperature=getattr(settings, 'LLM4DECOMPILE_TEMPERATURE', 0.2)
                        )
                        refined_code = response.choices[0].message.content if response.choices else ""
                        if refined_code and refined_code.strip():
                            return self.clean_tokens(refined_code)
                    except Exception as ex:
                        log.warning(f"LM Studio model '{m}' attempt failed: {ex}")
                if attempt == max_retries - 1:
                    log.error("All LM Studio refinement attempts exhausted")
                    return None

        for attempt in range(max_retries):
            try:
                log.info(f"[DEBUG] Tokenizing prompt (length: {len(prompt)}), attempt {attempt + 1}/{max_retries}")
                inputs = self.tokenizer(prompt, return_tensors="pt")

                if self.device == "cuda":
                    inputs = inputs.to("cuda")
                    log.info(f"[DEBUG] Moved inputs to CUDA")
                else:
                    log.info(f"[DEBUG] self.device: {self.device}, inputs on CPU")

                tokens_limit = max_new_tokens or settings.LLM4DECOMPILE_MAX_NEW_TOKENS

          
                if self._cpu_fallback:
                    cpu_max = 512
                    if tokens_limit > cpu_max:
                        log.warning(
                            f"CPU fallback: capping max_new_tokens from {tokens_limit} to {cpu_max}"
                            " to prevent system freeze"
                        )
                        tokens_limit = cpu_max

                log.info(f"[DEBUG] Starting model.generate with max_new_tokens: {tokens_limit}")

                def handler(signum, frame):
                    raise TimeoutError("Model generation timed out")

                if hasattr(signal, 'SIGALRM'):
                    signal.signal(signal.SIGALRM, handler)
                    signal.alarm(timeout_seconds)

                try:
                    with torch.no_grad():
                        log.info(f"[DEBUG] Inside torch.no_grad, calling model.generate")
                        outputs = self.model.generate(
                            **inputs,
                            max_new_tokens=tokens_limit,
                            temperature=settings.LLM4DECOMPILE_TEMPERATURE,
                            do_sample=True,
                            repetition_penalty=settings.LLM4DECOMPILE_REPETITION_PENALTY,
                            top_p=settings.LLM4DECOMPILE_TOP_P,
                            top_k=settings.LLM4DECOMPILE_TOP_K,
                            pad_token_id=self.tokenizer.eos_token_id
                        )
                        log.info(f"[DEBUG] model.generate completed")
                finally:
                    if hasattr(signal, 'SIGALRM'):
                        signal.alarm(0)

                refined_code = self.tokenizer.decode(outputs[0][len(inputs[0]):-1])
                refined_code = self.clean_tokens(refined_code)

                if not refined_code or not refined_code.strip():
                    log.warning(f"Refinement returned empty code on attempt {attempt + 1}")
                    if attempt < max_retries - 1:
                        time.sleep(2 ** attempt)
                        continue
                    else:
                        return None

                log.info(f"Refinement successful, output length: {len(refined_code)}")
                return refined_code

            except TimeoutError as e:
                log.error(f"Timeout during refinement attempt {attempt + 1}: {e}")
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                else:
                    return None
            except torch.cuda.OutOfMemoryError as e:
                log.error(f"CUDA out of memory during refinement attempt {attempt + 1}: {e}")
                torch.cuda.empty_cache()
                if attempt < max_retries - 1:
                    time.sleep(5)
                    continue
                else:
                    return None
            except Exception as e:
                log.error(f"Error during refinement attempt {attempt + 1}: {e}", exc_info=True)
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                else:
                    return None

        return None
    
    def refine_function_from_file(
        self, 
        input_file: Path, 
        output_file: Path
    ) -> bool:
        """
        Refine pseudo-code from a file and save to another file
        
        Args:
            input_file: Path to input pseudo-code file
            output_file: Path to save refined code
            
        Returns:
            bool: True if successful, False otherwise
        """
        try:
          
            pseudo_code = input_file.read_text(encoding='utf-8')
            
            
            refined_code = self.refine_pseudo_code(pseudo_code)
            if refined_code is None:
                return False
            
          
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text(refined_code, encoding='utf-8')
            
            log.info(f"Saved refined code to {output_file}")
            return True
            
        except Exception as e:
            log.error(f"Error refining from file: {e}")
            return False
    
    def is_available(self) -> bool:
        """Check if the refiner is available and initialized"""
        return self._initialized
    
    def get_device_info(self) -> Dict[str, Any]:
        """Get device information"""
        return {
            "device": self.device,
            "backend": self.backend,
            "cuda_available": torch.cuda.is_available(),
            "initialized": self._initialized,
            "model_path": self.model_path,
            "cpu_fallback": self._cpu_fallback,
        }



_refiner_instance: Optional[LLMRefiner] = None


def get_refiner() -> LLMRefiner:
    """Get or create the global refiner instance"""
    global _refiner_instance
    if _refiner_instance is None:
        _refiner_instance = LLMRefiner()
        _refiner_instance.load_model()
    return _refiner_instance


def initialize_refiner(model_path: Optional[str] = None) -> bool:
    """
    Initialize the global refiner instance
    
    Args:
        model_path: Optional custom model path
        
    Returns:
        bool: True if successful
    """
    global _refiner_instance
    try:
        _refiner_instance = LLMRefiner(model_path)
        return _refiner_instance.load_model()
    except Exception as e:
        log.error(f"Failed to initialize refiner: {e}")
        return False
