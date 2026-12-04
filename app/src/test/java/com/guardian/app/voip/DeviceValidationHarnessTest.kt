package com.guardian.app.voip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceValidationHarnessTest {

    @Test
    fun `harness tracks all 9 non-sensitive milestones and resets cleanly`() {
        DeviceValidationHarness.reset()
        assertEquals(ValidationMilestone.values().size, DeviceValidationHarness.milestones.value.size)
        assertFalse(DeviceValidationHarness.isRecorded(ValidationMilestone.NATIVE_MODEL_LOADED))

        DeviceValidationHarness.record(ValidationMilestone.NATIVE_MODEL_VALID, "ET12 ok")
        DeviceValidationHarness.record(ValidationMilestone.FIRST_ASR_RESULT_RECEIVED, "lang=hi")

        assertTrue(DeviceValidationHarness.isRecorded(ValidationMilestone.NATIVE_MODEL_VALID))
        assertTrue(DeviceValidationHarness.isRecorded(ValidationMilestone.FIRST_ASR_RESULT_RECEIVED))
        assertTrue(DeviceValidationHarness.summary().contains("NATIVE_MODEL_VALID=true"))

        DeviceValidationHarness.reset()
        assertFalse(DeviceValidationHarness.isRecorded(ValidationMilestone.NATIVE_MODEL_VALID))
    }
}
