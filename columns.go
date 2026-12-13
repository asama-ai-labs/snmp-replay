package main

// Columns are the generator walk list and the raw Prometheus names.
// Index label names match the MIB INDEX clause.

type column struct {
	name    string
	oid     string
	indexes []string
	module  string // inventory or telemetry
}

func systemColumns() []column {
	return []column{
		{name: "sysDescr", oid: "1.3.6.1.2.1.1.1", module: "inventory"},
		{name: "sysObjectID", oid: "1.3.6.1.2.1.1.2", module: "inventory"},
		{name: "sysContact", oid: "1.3.6.1.2.1.1.4", module: "inventory"},
		{name: "sysName", oid: "1.3.6.1.2.1.1.5", module: "inventory"},
		{name: "sysLocation", oid: "1.3.6.1.2.1.1.6", module: "inventory"},
	}
}

func panduitPDUColumns() []column {
	const p = "1.3.6.1.4.1.19536.16"
	pdu := []string{"panduitPduIndex"}
	phase := []string{"panduitPduIndex", "panduitPduPhaseIndex"}
	group := []string{"panduitPduIndex", "panduitPduGroupIndex"}
	outlet := []string{"panduitPduIndex", "panduitPduOutletIndex"}
	cols := systemColumns()
	inv := []column{
		{"panduitPduName", p + ".1.2.1.1.2", pdu, "inventory"},
		{"panduitPduManufacturer", p + ".1.2.1.1.3", pdu, "inventory"},
		{"panduitPduPartNumber", p + ".1.2.1.1.5", pdu, "inventory"},
		{"panduitPduSerialNum", p + ".1.2.1.1.6", pdu, "inventory"},
		{"panduitPduHwVersion", p + ".1.2.1.1.7", pdu, "inventory"},
		{"panduitPduNmcFwVersion", p + ".1.2.1.1.8", pdu, "inventory"},
		{"panduitPduInputType", p + ".1.3.1.1.1", pdu, "inventory"},
		{"panduitPduInputRating", p + ".1.3.1.1.2", pdu, "inventory"},
		{"panduitPduOutputVoltType", p + ".1.3.1.1.3", pdu, "inventory"},
		{"panduitPduPhaseName", p + ".1.4.1.1.2", phase, "inventory"},
		{"panduitPduPhaseCurrentRating", p + ".1.4.1.1.3", phase, "inventory"},
		{"panduitPduGroupName", p + ".1.5.1.1.2", group, "inventory"},
		{"panduitPduGroupType", p + ".1.5.1.1.3", group, "inventory"},
		{"panduitPduGroupBreakerRating", p + ".1.5.1.1.4", group, "inventory"},
		{"panduitPduGroupPhaseNumber", p + ".1.5.1.1.5", group, "inventory"},
		{"panduitPduGroupOutletCount", p + ".1.5.1.1.6", group, "inventory"},
		{"panduitPduOutletName", p + ".1.6.1.1.2", outlet, "inventory"},
		{"panduitPduOutletControllable", p + ".1.6.1.1.3", outlet, "inventory"},
		{"panduitPduOutletType", p + ".1.6.1.1.4", outlet, "inventory"},
		{"panduitPduOutletCurrentRating", p + ".1.6.1.1.5", outlet, "inventory"},
		{"panduitPduOutletPhaseNumber", p + ".1.6.1.1.6", outlet, "inventory"},
		{"panduitPduOutletGroupNumber", p + ".1.6.1.1.7", outlet, "inventory"},
	}
	tel := []column{
		{"panduitPduInputCurrent", p + ".1.3.2.1.1", pdu, "telemetry"},
		{"panduitPduInputAppPower", p + ".1.3.2.1.2", pdu, "telemetry"},
		{"panduitPduInputAppPowerPercent", p + ".1.3.2.1.3", pdu, "telemetry"},
		{"panduitPduInputActPower", p + ".1.3.2.1.4", pdu, "telemetry"},
		{"panduitPduInputActPowerStatus", p + ".1.3.2.1.5", pdu, "telemetry"},
		{"panduitPduInputFrequency", p + ".1.3.2.1.6", pdu, "telemetry"},
		{"panduitPduInputReActPower", p + ".1.3.2.1.7", pdu, "telemetry"},
		{"panduitPduInputPowerFactor", p + ".1.3.2.1.8", pdu, "telemetry"},
		{"panduitPduInputEnergy", p + ".1.3.2.1.9", pdu, "telemetry"},
		{"panduitPduInputLifetimeEnergy", p + ".1.3.2.1.10", pdu, "telemetry"},
		{"panduitPduPhaseCurrent", p + ".1.4.2.1.1", phase, "telemetry"},
		{"panduitPduPhaseVoltage", p + ".1.4.2.1.4", phase, "telemetry"},
		{"panduitPduPhaseAppPower", p + ".1.4.2.1.6", phase, "telemetry"},
		{"panduitPduPhaseActPower", p + ".1.4.2.1.8", phase, "telemetry"},
		{"panduitPduPhaseActPowerStatus", p + ".1.4.2.1.9", phase, "telemetry"},
		{"panduitPduPhaseFrequency", p + ".1.4.2.1.10", phase, "telemetry"},
		{"panduitPduPhaseCurrentLoadPercent", p + ".1.4.2.1.11", phase, "telemetry"},
		{"panduitPduPhaseReActPower", p + ".1.4.2.1.12", phase, "telemetry"},
		{"panduitPduPhasePowerFactor", p + ".1.4.2.1.13", phase, "telemetry"},
		{"panduitPduPhaseEnergy", p + ".1.4.2.1.14", phase, "telemetry"},
		{"panduitPduPhaseLifetimeEnergy", p + ".1.4.2.1.15", phase, "telemetry"},
		{"panduitPduGroupCurrent", p + ".1.5.2.1.1", group, "telemetry"},
		{"panduitPduGroupCurrentStatus", p + ".1.5.2.1.2", group, "telemetry"},
		{"panduitPduGroupVoltage", p + ".1.5.2.1.3", group, "telemetry"},
		{"panduitPduGroupAppPower", p + ".1.5.2.1.4", group, "telemetry"},
		{"panduitPduGroupActPower", p + ".1.5.2.1.5", group, "telemetry"},
		{"panduitPduGroupFrequency", p + ".1.5.2.1.6", group, "telemetry"},
		{"panduitPduGroupCurrentLoadPercent", p + ".1.5.2.1.7", group, "telemetry"},
		{"panduitPduGroupReActPower", p + ".1.5.2.1.8", group, "telemetry"},
		{"panduitPduGroupPowerFactor", p + ".1.5.2.1.9", group, "telemetry"},
		{"panduitPduGroupEnergy", p + ".1.5.2.1.10", group, "telemetry"},
		{"panduitPduGroupLifetimeEnergy", p + ".1.5.2.1.11", group, "telemetry"},
		{"panduitPduGroupBreakerState", p + ".1.5.2.1.13", group, "telemetry"},
		{"panduitPduOutletPowerState", p + ".1.6.2.1.1", outlet, "telemetry"},
		{"panduitPduOutletCurrent", p + ".1.6.2.1.2", outlet, "telemetry"},
		{"panduitPduOutletVoltage", p + ".1.6.2.1.3", outlet, "telemetry"},
		{"panduitPduOutletAppPower", p + ".1.6.2.1.4", outlet, "telemetry"},
		{"panduitPduOutletActPower", p + ".1.6.2.1.5", outlet, "telemetry"},
		{"panduitPduOutletActPowerStatus", p + ".1.6.2.1.6", outlet, "telemetry"},
		{"panduitPduOutletFrequency", p + ".1.6.2.1.7", outlet, "telemetry"},
		{"panduitPduOutletCurrentLoadPercent", p + ".1.6.2.1.8", outlet, "telemetry"},
		{"panduitPduOutletReActPower", p + ".1.6.2.1.9", outlet, "telemetry"},
		{"panduitPduOutletPowerFactor", p + ".1.6.2.1.10", outlet, "telemetry"},
		{"panduitPduOutletEnergy", p + ".1.6.2.1.11", outlet, "telemetry"},
		{"panduitPduOutletLifetimeEnergy", p + ".1.6.2.1.12", outlet, "telemetry"},
		{"panduitPduStatus", p + ".1.2.2.1.1", pdu, "telemetry"},
	}
	// Names are also walked on telemetry so a telemetry scrape can label series.
	tel = append(tel,
		column{"panduitPduPhaseName", p + ".1.4.1.1.2", phase, "telemetry"},
		column{"panduitPduGroupName", p + ".1.5.1.1.2", group, "telemetry"},
		column{"panduitPduOutletName", p + ".1.6.1.1.2", outlet, "telemetry"},
	)
	return append(cols, append(inv, tel...)...)
}

func panduitG5Columns() []column {
	const p = "1.3.6.1.4.1.19536.10.1"
	id := []string{"pdug5IdentIndex"}
	phase := []string{"pdug5IdentIndex", "pdug5InputPhaseIndex"}
	group := []string{"pdug5IdentIndex", "pdug5GroupIndex"}
	outlet := []string{"pdug5IdentIndex", "pdug5OutletIndex"}
	cols := systemColumns()
	return append(cols, []column{
		{"pdug5Model", p + ".1.2.1.3", id, "inventory"},
		{"pdug5Manufacturer", p + ".1.2.1.4", id, "inventory"},
		{"pdug5FirmwareVersion", p + ".1.2.1.5", id, "inventory"},
		{"pdug5HWVersion", p + ".1.2.1.17", id, "inventory"},
		{"pdug5PartNumber", p + ".1.2.1.7", id, "inventory"},
		{"pdug5SerialNumber", p + ".1.2.1.8", id, "inventory"},
		{"pdug5InputType", p + ".2.1.1.1", id, "inventory"},
		{"pdug5InputPhaseVoltageMeasType", p + ".2.2.1.2", phase, "inventory"},
		{"pdug5InputPhaseCurrentRating", p + ".2.2.1.10", phase, "inventory"},
		{"pdug5GroupName", p + ".3.1.1.2", group, "inventory"},
		{"pdug5GroupType", p + ".3.1.1.3", group, "inventory"},
		{"pdug5GroupVoltageMeasType", p + ".3.1.1.4", group, "inventory"},
		{"pdug5groupCurrentRating", p + ".3.1.1.11", group, "inventory"},
		{"pdug5GroupOutletCount", p + ".3.1.1.25", group, "inventory"},
		{"pdug5OutletName", p + ".5.1.1.2", outlet, "inventory"},
		{"pdug5OutletType", p + ".5.1.1.3", outlet, "inventory"},
		{"pdug5OutletCurrentRating", p + ".5.1.1.4", outlet, "inventory"},
		{"pdug5OutletBranch", p + ".5.1.1.18", outlet, "inventory"},
		{"pdug5OutletControlSwitchable", p + ".5.2.1.8", outlet, "inventory"},
		{"pdug5GroupName", p + ".3.1.1.2", group, "telemetry"},
		{"pdug5GroupType", p + ".3.1.1.3", group, "telemetry"},
		{"pdug5InputFrequency", p + ".2.1.1.2", id, "telemetry"},
		{"pdug5InputPowerVA", p + ".2.1.1.4", id, "telemetry"},
		{"pdug5InputPowerWatts", p + ".2.1.1.5", id, "telemetry"},
		{"pdug5InputTotalEnergy", p + ".2.1.1.6", id, "telemetry"},
		{"pdug5InputResettableEnergy", p + ".2.1.1.8", id, "telemetry"},
		{"pdug5InputPowerFactor", p + ".2.1.1.9", id, "telemetry"},
		{"pdug5InputPowerVAR", p + ".2.1.1.10", id, "telemetry"},
		{"pdug5InputTotalCurrent", p + ".2.1.1.11", id, "telemetry"},
		{"pdug5InputPhaseVoltage", p + ".2.2.1.3", phase, "telemetry"},
		{"pdug5InputPhaseCurrent", p + ".2.2.1.11", phase, "telemetry"},
		{"pdug5InputPhasePowerVA", p + ".2.2.1.19", phase, "telemetry"},
		{"pdug5InputPhasePowerWatts", p + ".2.2.1.20", phase, "telemetry"},
		{"pdug5InputPhasePowerWattHour", p + ".2.2.1.21", phase, "telemetry"},
		{"pdug5InputPhasePowerFactor", p + ".2.2.1.23", phase, "telemetry"},
		{"pdug5InputPhasePowerVAR", p + ".2.2.1.24", phase, "telemetry"},
		{"pdug5GroupVoltage", p + ".3.1.1.5", group, "telemetry"},
		{"pdug5GroupCurrent", p + ".3.1.1.12", group, "telemetry"},
		{"pdug5GroupPowerVA", p + ".3.1.1.19", group, "telemetry"},
		{"pdug5GroupPowerWatts", p + ".3.1.1.20", group, "telemetry"},
		{"pdug5GroupPowerWattHour", p + ".3.1.1.21", group, "telemetry"},
		{"pdug5GroupPowerFactor", p + ".3.1.1.23", group, "telemetry"},
		{"pdug5GroupPowerVAR", p + ".3.1.1.24", group, "telemetry"},
		{"pdug5GroupBreakerStatus", p + ".3.1.1.26", group, "telemetry"},
		{"pdug5OutletControlStatus", p + ".5.2.1.1", outlet, "telemetry"},
	}...)
}

func raritanColumns() []column {
	const p = "1.3.6.1.4.1.13742.6"
	pdu := []string{"pduId"}
	inlet := []string{"pduId", "inletId", "sensorType"}
	pole := []string{"pduId", "inletId", "inletPoleIndex", "sensorType"}
	ocp := []string{"pduId", "overCurrentProtectorIndex", "sensorType"}
	outlet := []string{"pduId", "outletId", "sensorType"}
	outletID := []string{"pduId", "outletId"}
	board := []string{"pduId", "boardType", "boardIndex"}
	cols := systemColumns()
	cols = append(cols, []column{
		{"pduManufacturer", p + ".3.2.1.1.2", pdu, "inventory"},
		{"pduModel", p + ".3.2.1.1.3", pdu, "inventory"},
		{"pduSerialNumber", p + ".3.2.1.1.4", pdu, "inventory"},
		{"pduRatedVoltage", p + ".3.2.1.1.5", pdu, "inventory"},
		{"pduRatedCurrent", p + ".3.2.1.1.6", pdu, "inventory"},
		{"pduRatedFrequency", p + ".3.2.1.1.7", pdu, "inventory"},
		{"pduRatedVA", p + ".3.2.1.1.8", pdu, "inventory"},
		{"boardFirmwareVersion", p + ".3.2.3.1.6", board, "inventory"},
		{"pduName", p + ".3.2.2.1.13", pdu, "inventory"},
		{"inletLabel", p + ".3.3.3.1.2", []string{"pduId", "inletId"}, "inventory"},
		{"inletPoleCount", p + ".3.3.3.1.5", []string{"pduId", "inletId"}, "inventory"},
		{"inletPoleLine", p + ".3.3.5.1.1", []string{"pduId", "inletId", "inletPoleIndex"}, "inventory"},
		{"overCurrentProtectorLabel", p + ".3.4.3.1.2", []string{"pduId", "overCurrentProtectorIndex"}, "inventory"},
		{"overCurrentProtectorType", p + ".3.4.3.1.4", []string{"pduId", "overCurrentProtectorIndex"}, "inventory"},
		{"overCurrentProtectorRatedCurrent", p + ".3.4.3.1.5", []string{"pduId", "overCurrentProtectorIndex"}, "inventory"},
		{"overCurrentProtectorPoleLine", p + ".3.4.5.1.2", []string{"pduId", "overCurrentProtectorIndex", "overCurrentProtectorPoleIndex"}, "inventory"},
		{"outletLabel", p + ".3.5.3.1.2", outletID, "inventory"},
		{"outletRatedCurrent", p + ".3.5.3.1.7", outletID, "inventory"},
		{"outletSwitchable", p + ".3.5.3.1.28", outletID, "inventory"},
		{"outletReceptacleDescriptor", p + ".3.5.3.1.29", outletID, "inventory"},
		{"outletPowerSource", p + ".3.5.3.1.33", outletID, "inventory"},
		{"outletPoleLine", p + ".3.5.5.1.1", []string{"pduId", "outletId", "outletPoleIndex"}, "inventory"},
		{"inletLabel", p + ".3.3.3.1.2", []string{"pduId", "inletId"}, "telemetry"},
		{"inletPoleLine", p + ".3.3.5.1.1", []string{"pduId", "inletId", "inletPoleIndex"}, "telemetry"},
		{"overCurrentProtectorLabel", p + ".3.4.3.1.2", []string{"pduId", "overCurrentProtectorIndex"}, "telemetry"},
		{"outletLabel", p + ".3.5.3.1.2", outletID, "telemetry"},
		{"outletSwitchingState", p + ".4.1.2.1.3", outletID, "telemetry"},
		{"outletSensorDecimalDigits", p + ".3.5.4.1.7", outlet, "inventory"},
		{"inletSensorDecimalDigits", p + ".3.3.4.1.7", inlet, "inventory"},
		{"inletPoleSensorDecimalDigits", p + ".3.3.6.1.7", pole, "inventory"},
		{"overCurrentProtectorSensorDecimalDigits", p + ".3.4.4.1.7", ocp, "inventory"},
		{"measurementsInletSensorValue", p + ".5.2.3.1.4", inlet, "telemetry"},
		{"measurementsInletSensorState", p + ".5.2.3.1.3", inlet, "telemetry"},
		{"measurementsInletPoleSensorValue", p + ".5.2.4.1.4", pole, "telemetry"},
		{"measurementsInletPoleSensorState", p + ".5.2.4.1.3", pole, "telemetry"},
		{"measurementsOverCurrentProtectorSensorValue", p + ".5.3.3.1.4", ocp, "telemetry"},
		{"measurementsOverCurrentProtectorSensorState", p + ".5.3.3.1.3", ocp, "telemetry"},
		{"measurementsOverCurrentProtectorSensorState", p + ".5.3.3.1.3", ocp, "telemetry"},
		{"measurementsOutletSensorValue", p + ".5.4.3.1.4", outlet, "telemetry"},
		{"measurementsOutletSensorState", p + ".5.4.3.1.3", outlet, "telemetry"},
	}...)
	return cols
}

func geistColumns() []column {
	const p = "1.3.6.1.4.1.21239.5.2"
	main := []string{"pduMainIndex"}
	phase := []string{"pduPhaseIndex"}
	breaker := []string{"pduBreakerIndex"}
	outlet := []string{"pduOutletMeterIndex"}
	sw := []string{"pduOutletSwitchIndex"}
	cols := systemColumns()
	return append(cols, []column{
		{"productVersion", p + ".1.2", nil, "inventory"},
		{"productModelNumber", p + ".1.8", nil, "inventory"},
		{"productPartNumber", p + ".1.9", nil, "inventory"},
		{"productSerialNumber", p + ".1.10", nil, "inventory"},
		{"productManufacturer", p + ".1.15", nil, "inventory"},
		{"pduMainName", p + ".3.1.1.3", main, "inventory"},
		{"pduMeterType", p + ".3.1.1.6", main, "inventory"},
		{"pduTotalName", p + ".3.1.1.7", main, "inventory"},
		{"pduPhaseName", p + ".3.2.1.2", phase, "inventory"},
		{"pduBreakerName", p + ".3.3.1.2", breaker, "inventory"},
		{"pduOutletMeterName", p + ".3.6.1.2", outlet, "inventory"},
		{"pduTotalRealPower", p + ".3.1.1.9", main, "telemetry"},
		{"pduTotalApparentPower", p + ".3.1.1.10", main, "telemetry"},
		{"pduTotalPowerFactor", p + ".3.1.1.11", main, "telemetry"},
		{"pduTotalEnergy", p + ".3.1.1.12", main, "telemetry"},
		{"pduPhaseVoltage", p + ".3.2.1.4", phase, "telemetry"},
		{"pduPhaseCurrent", p + ".3.2.1.8", phase, "telemetry"},
		{"pduPhaseRealPower", p + ".3.2.1.12", phase, "telemetry"},
		{"pduPhaseApparentPower", p + ".3.2.1.13", phase, "telemetry"},
		{"pduPhasePowerFactor", p + ".3.2.1.14", phase, "telemetry"},
		{"pduPhaseEnergy", p + ".3.2.1.15", phase, "telemetry"},
		{"pduBreakerCurrent", p + ".3.3.1.4", breaker, "telemetry"},
		{"pduBreakerVoltage", p + ".3.3.1.8", breaker, "telemetry"},
		{"pduBreakerRealPower", p + ".3.3.1.12", breaker, "telemetry"},
		{"pduBreakerApparentPower", p + ".3.3.1.13", breaker, "telemetry"},
		{"pduBreakerPowerFactor", p + ".3.3.1.14", breaker, "telemetry"},
		{"pduBreakerEnergy", p + ".3.3.1.15", breaker, "telemetry"},
		{"pduOutletSwitchState", p + ".3.5.1.4", sw, "telemetry"},
		{"pduOutletMeterVoltage", p + ".3.6.1.4", outlet, "telemetry"},
		{"pduOutletMeterCurrent", p + ".3.6.1.8", outlet, "telemetry"},
		{"pduOutletMeterRealPower", p + ".3.6.1.12", outlet, "telemetry"},
		{"pduOutletMeterApparentPower", p + ".3.6.1.13", outlet, "telemetry"},
		{"pduOutletMeterPowerFactor", p + ".3.6.1.14", outlet, "telemetry"},
		{"pduOutletMeterEnergy", p + ".3.6.1.15", outlet, "telemetry"},
	}...)
}
