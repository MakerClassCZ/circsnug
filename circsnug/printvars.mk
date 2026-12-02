# Used by `csnug flags`: prints every CIRCUITPY_* make variable, expanded.
.PHONY: csnug-print-vars
csnug-print-vars:
	@$(foreach v,$(sort $(filter CIRCUITPY_%,$(.VARIABLES))),echo '$(v)=$(strip $($(v)))';)
