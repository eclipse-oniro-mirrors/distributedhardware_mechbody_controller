/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "blesendmanagerthree_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>
#include <vector>

#define private public
#include "ble_send_manager.h"
#undef private
#include "mechbody_controller_log.h"
#include "securec.h"

using namespace OHOS::Bluetooth;
// Named constants for codecheck G.CNS.02 compliance
static constexpr uint32_t FUZZ_VAL_0 = 0;
static constexpr uint32_t FUZZ_VAL_1 = 1;
static constexpr uint32_t FUZZ_VAL_2 = 2;
static constexpr uint32_t FUZZ_VAL_3 = 3;
static constexpr uint32_t FUZZ_VAL_4 = 4;
static constexpr uint32_t FUZZ_VAL_5 = 5;

namespace OHOS {
using namespace OHOS::MechBodyController;
using namespace OHOS::Bluetooth;
namespace {
const std::string TAG = "BleSendManager";
const std::string TARGET_DEVICE_NAME = "";
const int TRANSPORT_SIZE_VALUE = 3;
std::unique_ptr<std::thread> delayThread;

BleSendManager& bleSendManager = BleSendManager::GetInstance();
}

void MechbodyGattcWriteCharacteristicFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint8_t dataLen = fdp.ConsumeIntegral<uint8_t>();
    if (dataLen == 0) {
        return;
    }
    std::vector<uint8_t> dataInput = fdp.ConsumeBytes<uint8_t>(dataLen);
    if (dataInput.empty()) {
        return;
    }
    uint8_t *dataInputPtr = dataInput.data();
    dataLen = static_cast<uint8_t>(dataInput.size());
    std::string address = fdp.ConsumeRandomLengthString();
    int transport = fdp.ConsumeIntegral<int>() % TRANSPORT_SIZE_VALUE;
    BluetoothRemoteDevice device(address, transport);

    BleSendManager& bleSendManager = BleSendManager::GetInstance();
    bleSendManager.gattClient_ = std::make_shared<GattClient>(device);
    bleSendManager.MechbodyGattcWriteCharacteristic(dataInputPtr, dataLen);
    bleSendManager.MechbodyGattcWriteCharacteristic(nullptr, dataLen);
}

void SendDataFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint8_t dataLen = fdp.ConsumeIntegral<uint8_t>();
    if (dataLen == 0) {
        return;
    }
    std::vector<uint8_t> dataInput = fdp.ConsumeBytes<uint8_t>(dataLen);
    if (dataInput.empty()) {
        return;
    }
    uint8_t *dataInputPtr = dataInput.data();
    dataLen = static_cast<uint8_t>(dataInput.size());

    BleSendManager& bleSendManager = BleSendManager::GetInstance();
    bleSendManager.SendData(dataInputPtr, dataLen);
    bleSendManager.SendData(nullptr, dataLen);
}

void OnScanCallbackBleCentralManagerCallbackImplFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    BleScanResult result;
    FuzzedDataProvider fdp(data, size);
    std::string name = fdp.ConsumeRandomLengthString();
    result.name_ = name;

    std::shared_ptr<BleCentralManagerCallbackImpl> bleCentralManagerCallback =
        std::make_shared<BleCentralManagerCallbackImpl>();
    bleCentralManagerCallback->OnScanCallback(result);
}

void OnGattDisconnectFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    MechInfo mechInfo;
    FuzzedDataProvider fdp(data, size);
    std::string macHash = fdp.ConsumeRandomLengthString();
    std::string mechName = fdp.ConsumeRandomLengthString();
    mechInfo.mechName = mechName;

    BleSendManager& bleSendManager = BleSendManager::GetInstance();
    bleSendManager.OnGattDisconnect(mechInfo);
}

void MechbodyGattcConnectFuzzTest(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    std::string mac = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();

    BleSendManager& bleSendManager = BleSendManager::GetInstance();
    bleSendManager.MechbodyGattcConnect(mac, deviceName);
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return 0;
    }

    FuzzedDataProvider fdp(data, size);
    uint8_t choice = fdp.ConsumeIntegral<uint8_t>() % FUZZ_VAL_5;
    auto remaining = fdp.ConsumeRemainingBytes<uint8_t>();
    const uint8_t *actionData = remaining.data();
    size_t actionSize = remaining.size();

    switch (choice) {
        case FUZZ_VAL_0:
            OHOS::MechbodyGattcWriteCharacteristicFuzzTest(actionData, actionSize);
            break;
        case FUZZ_VAL_1:
            OHOS::SendDataFuzzTest(actionData, actionSize);
            break;
        case FUZZ_VAL_2:
            OHOS::OnScanCallbackBleCentralManagerCallbackImplFuzzTest(actionData, actionSize);
            break;
        case FUZZ_VAL_3:
            OHOS::OnGattDisconnectFuzzTest(actionData, actionSize);
            break;
        case FUZZ_VAL_4:
            OHOS::MechbodyGattcConnectFuzzTest(actionData, actionSize);
            break;
        default:
            break;
    }
    return 0;
}