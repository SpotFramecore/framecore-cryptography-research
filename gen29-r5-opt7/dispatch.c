int aegis_runtime_has_avx512f(void){return 0;}
#ifdef FCR_DISABLE_VAES
int aegis_runtime_has_vaes(void){return 0;}
#endif
