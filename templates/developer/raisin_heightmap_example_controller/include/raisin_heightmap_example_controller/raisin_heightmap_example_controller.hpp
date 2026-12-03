// Copyright (c) 2026 Raion Robotics Inc.
//
// Any unauthorized copying, alteration, distribution, transmission,
// performance, display or use of this material is prohibited.
//
// All rights reserved.

#ifndef RAISIN_HEIGHTMAP_EXAMPLE_CONTROLLER_RAISIN_HEIGHTMAP_EXAMPLE_CONTROLLER_HPP_
#define RAISIN_HEIGHTMAP_EXAMPLE_CONTROLLER_RAISIN_HEIGHTMAP_EXAMPLE_CONTROLLER_HPP_

// STL
#include <array>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

// external
#include <Eigen/Core>

// internal
#include "raisin_controller/controller.hpp"
#include "raisin_util/neuralNet.hpp"

namespace raisin
{

namespace controller
{

/**
 * Example controller for a policy trained in a RaisimGymTorch environment like
 * rsg_anymal_terrain, with a velocity command added to the observation.
 * The robot state, the command and the terrain heights around the base go through an MLP,
 * and the action becomes the joint PD target.
 * Uses the iekf plugin (base state) and the grid_mapping plugin (height map).
 * Rename the package to <robot>_<name>_controller so that the robot node loads it.
 */
class RaisinHeightmapExampleController : public Controller {
 public:
  static constexpr int JOINT_DIM = 12;
  /// Height samples on a grid around the base that turns with the heading [m].
  static constexpr std::array<double, 7> SCAN_X = {-0.4, -0.2, 0.0, 0.2, 0.4, 0.6, 0.8};
  static constexpr std::array<double, 5> SCAN_Y = {-0.3, -0.15, 0.0, 0.15, 0.3};
  static constexpr int SCAN_DIM = int(SCAN_X.size() * SCAN_Y.size());
  /// command 3, gravity 3, joint position 12, base velocity 6, joint velocity 12, height 35
  static constexpr int OBS_DIM = 3 + 3 + JOINT_DIM + 6 + JOINT_DIM + SCAN_DIM;

  /**
   * @param worldHub estimated world holding the robot and the height map
   * @param serverHub visualization server of worldHub
   * @param worldSim simulated world, used only in simulation
   * @param serverSim visualization server of worldSim
   * @param globalResource shared node resources
   */
  RaisinHeightmapExampleController(raisim::World& worldHub, raisim::RaisimServer& serverHub,
    raisim::World& worldSim, raisim::RaisimServer& serverSim, GlobalResource& globalResource);

  /**
   * Loads the parameters, the policy and the observation statistics.
   * @return false if a policy file is missing
   */
  bool create() final;

  /**
   * Holds the current pose. Called before the controller starts.
   * @return true
   */
  bool init() final;

  /**
   * Same as init().
   * @return true
   */
  bool reset() final;

  /**
   * Runs the policy once every control_dt and writes the joint PD target.
   * @return true
   */
  bool advance() final;

  /**
   * Stores the velocity command (x, y, yaw rate).
   * @param msg command from the joystick or another command source
   */
  void commandCallback(const raisin_interfaces::msg::Command::SharedPtr msg) final;

  /**
   * @return the last normalized observation given to the policy
   */
  const Eigen::VectorXf& getObservation() const { return obs_; }

 private:
  void updateObservation();
  void updateAction();

  parameter::ParameterContainer& param_;
  raisim::nn::Linear<float, raisim::nn::ActivationType::leaky_relu> actor_;
  Eigen::VectorXf obsMean_, obsVar_, obs_;

  raisim::HeightMap* heightMap_ = nullptr;
  std::mutex commandMutex_;
  Eigen::Vector3d command_ = Eigen::Vector3d::Zero();

  Eigen::VectorXd gc_, gv_, pGain_, dGain_, pTarget_, dTarget_, nominalJoints_, jointTarget_;
  double controlDt_ = 0.01;
  double actionScale_ = 0.4;
  double nominalBaseHeight_ = 0.5;
  double lastControlTime_ = 0.;
};

} // namespace controller

} // namespace raisin

#endif // RAISIN_HEIGHTMAP_EXAMPLE_CONTROLLER_RAISIN_HEIGHTMAP_EXAMPLE_CONTROLLER_HPP_
