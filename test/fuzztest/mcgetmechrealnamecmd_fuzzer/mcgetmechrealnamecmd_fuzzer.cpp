/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "mcgetmechrealnamecmd_fuzzer.h"

#include <fuzzer/FuzzedDataProvider.h>
#include <string>
#include <memory>
#include <securec.h>

#include "mc_get_mech_real_name_cmd.h"
#include "mc_data_buffer.h"

namespace OHOS {
namespace MechBodyController {

static constexpr size_t MECH_NAME_HEADER_SIZE = 5;
static constexpr uint8_t CMD_GET_MECH_NAME_TYPE = 0x06;

static void FillNameDataToBuffer(FuzzedDataProvider &provider, std::shared_ptr<MechDataBuffer> &dataBuffer,
    uint8_t resultLength, size_t dataSize, size_t offset)
{
    if (resultLength == 0) {
        return;
    }
    std::vector<uint8_t> nameData = provider.ConsumeBytes<uint8_t>(resultLength);
    if (!nameData.empty()) {
        (void)memcpy_s(dataBuffer->Data() + offset, dataSize - offset, nameData.data(), nameData.size());
    }
}

void GetMechRealNameCmdFuzzTest(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    GetMechRealNameCmd cmd;
    auto buffer = cmd.Marshal();
    uint8_t resultLength = provider.ConsumeIntegral<uint8_t>();
    size_t dataSize = MECH_NAME_HEADER_SIZE + resultLength;
    std::shared_ptr<MechDataBuffer> dataBuffer = std::make_shared<MechDataBuffer>(dataSize);
    if (dataBuffer != nullptr) {
        dataBuffer->SetRange(0, dataSize);
        if (dataBuffer->Data() != nullptr) {
            uint8_t result = provider.ConsumeIntegral<uint8_t>();
            uint8_t resultType = CMD_GET_MECH_NAME_TYPE;
            size_t offset = 0;
            uint8_t reserved = 0;
            memcpy_s(dataBuffer->Data() + offset, dataSize - offset, &reserved, sizeof(reserved));
            offset += sizeof(reserved);
            memcpy_s(dataBuffer->Data() + offset, dataSize - offset, &reserved, sizeof(reserved));
            offset += sizeof(reserved);
            (void)memcpy_s(dataBuffer->Data() + offset, dataSize - offset, &result, sizeof(result));
            offset += sizeof(result);
            (void)memcpy_s(dataBuffer->Data() + offset, dataSize - offset, &resultType, sizeof(resultType));
            offset += sizeof(resultType);
            (void)memcpy_s(dataBuffer->Data() + offset, dataSize - offset, &resultLength, sizeof(resultLength));
            offset += sizeof(resultLength);
            FillNameDataToBuffer(provider, dataBuffer, resultLength, dataSize, offset);
        }
    }
    cmd.TriggerResponse(dataBuffer);
    std::string params = cmd.GetParams();
    uint8_t result = cmd.GetResult();
    (void)params;
    (void)result;
}

} // namespace MechBodyController
} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::MechBodyController::GetMechRealNameCmdFuzzTest(data, size);
    return 0;
}